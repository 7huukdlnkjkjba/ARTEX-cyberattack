package memory

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

func errNotFound(id string) error { return fmt.Errorf("memory %q not found", id) }

// Retention implements Ebbinghaus-style forgetting: R = exp(-days / S).
// S is the memory's strength in days, reinforced every time it is recalled.
func (it *Item) Retention(now time.Time) float64 {
	s := it.Strength
	if s <= 0 {
		s = 14 + 76*it.Importance
	}
	anchor := it.LastRecalled
	if anchor.IsZero() {
		anchor = it.CreatedAt
	}
	days := now.Sub(anchor).Hours() / 24.0
	if days <= 0 {
		return 1.0
	}
	return math.Exp(-days / s)
}

// Reinforce is the "回忆强化" effect: remembering a fact slows its future decay.
func (it *Item) Reinforce(now time.Time) {
	it.Strength = min(365.0, it.Strength*1.25+4*it.Importance)
	it.RecallCount++
	it.LastRecalled = now
	it.AccessCount++
}

// Remember explicitly re-activates one memory (operator or agent "回想一下").
func (e *Engine) Remember(bank, id string) (*Item, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.ensureBank(bank)
	if err != nil {
		return nil, err
	}
	it, ok := st.Items[id]
	if !ok || it.Archived {
		return nil, errNotFound(id)
	}
	it.Reinforce(e.now())
	if err := e.persistItemLocked(st, it); err != nil {
		return nil, err
	}
	cp := *it
	return &cp, nil
}

// forgetCandidate is a scored eviction candidate for Forget.
type forgetCandidate struct {
	it   *Item
	why  string
	sort float64
}

// ForgetOptions controls graded forgetting.
type ForgetOptions struct {
	Bank      string
	Query     string  // optional semantic target ("忘掉关于 X 的事")
	Threshold float64 // retention below this is forgotten (default bank config 0.12)
	DryRun    bool
	MaxLive   int // optional capacity cap; evict lowest salience beyond this
}

// Forget implements human-like forgetting: unused memories fade by retention
// strength, targeted memories can be let go by meaning, and capacity pressure
// evicts the lowest salience first. Forgotten rows are archived, never wiped.
func (e *Engine) Forget(ctx context.Context, opt ForgetOptions) (ForgetReport, error) {
	rep := ForgetReport{Bank: opt.Bank, DryRun: opt.DryRun}
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.ensureBank(opt.Bank)
	if err != nil {
		return rep, err
	}
	th := opt.Threshold
	if th <= 0 {
		th = st.Config.ForgettingThreshold
	}
	rep.Threshold = th
	now := e.now()

	qVec := embedText(opt.Query, e.EmbedDim)
	qTerms := tokenize(opt.Query)
	var cands []forgetCandidate
	for _, id := range sortedIDs(st.Items) {
		it := st.Items[id]
		if it.Archived || it.Kind == Observation {
			continue
		}
		r := it.Retention(now)
		salience := r * (0.5 + 0.5*it.Importance)
		switch {
		case opt.Query != "" && (cosine(qVec, it.Embedding) >= 0.25 || tokenOverlap(qTerms, it.Content) >= 0.25):
			cands = append(cands, forgetCandidate{it, "intentional_forget", salience})
		case r < th && it.Importance < 0.7:
			cands = append(cands, forgetCandidate{it, "decayed", salience})
		}
	}
	// Capacity eviction selects lowest-salience live items beyond MaxLive.
	if opt.MaxLive > 0 {
		var live []forgetCandidate
		for _, it := range st.Items {
			if it.Archived {
				continue
			}
			r := it.Retention(now)
			live = append(live, forgetCandidate{it, "capacity", r * (0.5 + 0.5 * it.Importance)})
		}
		sort.Slice(live, func(i, j int) bool { return live[i].sort < live[j].sort })
		if len(live) > opt.MaxLive {
			for _, c := range live[:len(live)-opt.MaxLive] {
				if !hasCandidate(cands, c.it.ID) {
					cands = append(cands, c)
				}
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].sort < cands[j].sort })
	seen := map[string]bool{}
	for _, c := range cands {
		if seen[c.it.ID] {
			continue
		}
		seen[c.it.ID] = true
		rep.Forgotten = append(rep.Forgotten, c.it.ID)
		if opt.DryRun {
			continue
		}
		c.it.Archived = true
		c.it.ArchiveReason = "forgotten:" + c.why
		if err := e.persistItemLocked(st, c.it); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// CompressOptions controls hierarchical compression (raw episode -> summary).
type CompressOptions struct {
	Bank      string
	DryRun    bool
	MaxGroups int // default 8
	MinItems  int // default 2
}

// Compress folds fading but valuable clusters into one condensed summary with
// evidence links, archiving the originals as "compressed". This is the human
// equivalent of remembering the gist while losing the verbatim detail.
func (e *Engine) Compress(ctx context.Context, opt CompressOptions) (CompressReport, error) {
	rep := CompressReport{Bank: opt.Bank, DryRun: opt.DryRun}
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.ensureBank(opt.Bank)
	if err != nil {
		return rep, err
	}
	now := e.now()
	minItems := opt.MinItems
	if minItems <= 0 {
		minItems = 2
	}
	maxGroups := opt.MaxGroups
	if maxGroups <= 0 {
		maxGroups = 8
	}
	th := st.Config.CompressionThreshold
	if th <= 0 {
		th = 0.55
	}
	// Candidates: faded (R < th) but non-trivial importance, not already compressed.
	var cands []*Item
	for _, id := range sortedIDs(st.Items) {
		it := st.Items[id]
		if it.Archived || it.CompressionLevel > 0 || it.Kind == Observation {
			continue
		}
		if it.Retention(now) < th && it.Importance >= 0.4 {
			cands = append(cands, it)
		}
	}
	// Group by dominant entity, then by semantic similarity.
	groups := map[string][]*Item{}
	for _, it := range cands {
		key := "misc"
		if len(it.Entities) > 0 {
			key = it.Entities[0]
		}
		groups[key] = append(groups[key], it)
	}
	keys := sortedIDs(groups)
	sort.Slice(keys, func(i, j int) bool { return len(groups[keys[i]]) > len(groups[keys[j]]) })
	if len(keys) > maxGroups {
		keys = keys[:maxGroups]
	}
	for _, key := range keys {
		members := groups[key]
		if len(members) < minItems {
			continue
		}
		rep.Groups++
		summary := e.synthesizeSummary(members, key)
		if opt.DryRun {
			rep.Summaries = append(rep.Summaries, summary)
			for _, m := range members {
				rep.ArchivedIDs = append(rep.ArchivedIDs, m.ID)
			}
			continue
		}
		sum := &Item{
			ID: newID(st.Config.ID, "summary:"+summary, now), Bank: st.Config.ID,
			Kind: Observation, Durability: Permanent, Content: summary,
			Entities: uniqueStrings([]string{key}),
			Evidence: collectIDs(members), ProofCount: len(members),
			Confidence: avgConfidence(members), Importance: maxImportance(members),
			CompressionLevel: 1,
			CreatedAt: now, UpdatedAt: now, LastRecalled: now,
			Strength: 90,
		}
		st.Items[sum.ID] = sum
		if err := e.persistItemLocked(st, sum); err != nil {
			return rep, err
		}
		rep.Summaries = append(rep.Summaries, sum.ID)
		for _, m := range members {
			m.Archived = true
			m.ArchiveReason = "compressed"
			m.MergedInto = sum.ID
			if err := e.persistItemLocked(st, m); err != nil {
				return rep, err
			}
			rep.ArchivedIDs = append(rep.ArchivedIDs, m.ID)
		}
	}
	return rep, nil
}

func (e *Engine) synthesizeSummary(members []*Item, key string) string {
	if e.Merger != nil {
		if content, keep, err := e.Merger.Merge(members); err == nil && keep && strings.TrimSpace(content) != "" {
			return strings.TrimSpace(content)
		}
	}
	sort.Slice(members, func(i, j int) bool { return members[i].Importance > members[j].Importance })
	var parts []string
	for _, m := range members {
		if len(parts) >= 4 {
			break
		}
		parts = append(parts, strings.TrimSpace(m.Content))
	}
	return "【压缩记忆/" + key + "】" + strings.Join(parts, "；") +
		"（源自 " + itoa(len(members)) + " 条原始记忆）"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func collectIDs(items []*Item) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.ID)
	}
	return out
}

func avgConfidence(items []*Item) float64 {
	var s float64
	for _, it := range items {
		s += it.Confidence
	}
	return s / float64(max(1, len(items)))
}

func maxImportance(items []*Item) float64 {
	m := 0.0
	for _, it := range items {
		if it.Importance > m {
			m = it.Importance
		}
	}
	return m
}

func tokenOverlap(terms []string, content string) float64 {
	if len(terms) == 0 {
		return 0
	}
	c := map[string]bool{}
	for _, t := range tokenize(content) {
		c[t] = true
	}
	hit := 0
	for _, t := range terms {
		if c[t] {
			hit++
		}
	}
	return float64(hit) / float64(len(terms))
}

func hasCandidate(list []forgetCandidate, id string) bool {
	for _, c := range list {
		if c.it.ID == id {
			return true
		}
	}
	return false
}
