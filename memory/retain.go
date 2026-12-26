package memory

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// RetainRequest is Hindsight's retain input with ALMA source/temporal anchoring.
type RetainRequest struct {
	Bank      string     `json:"bank"`
	Content   string     `json:"content"`
	Context   string     `json:"context,omitempty"`
	Timestamp *time.Time `json:"timestamp,omitempty"` // original source sent-at, not save time
	SourceID  string     `json:"source_id,omitempty"`
	Kind      Kind       `json:"kind,omitempty"`
	Durability Durability `json:"durability,omitempty"`
	Origin    string     `json:"origin,omitempty"`
	Tags      []string   `json:"tags,omitempty"`
	Importance float64   `json:"importance,omitempty"`
}

// RetainResult reports what was written and what defense/consolidation did.
type RetainResult struct {
	IDs          []string `json:"ids"`
	Updated      []string `json:"updated,omitempty"`
	Redactions   []string `json:"redactions,omitempty"`
	Observations []string `json:"observations,omitempty"`
	Superseded   []string `json:"superseded,omitempty"`
}

var (
	entityRe = regexp.MustCompile(`(?m)(?:[A-Z][A-Za-z0-9._-]{1,}|[\p{Han}]{2,6}(?:系统|服务|框架|公司|项目|用户|工具|端口|漏洞))`)
	dateRe   = regexp.MustCompile(`\b(20\d\d[-/.]\d\d?[-/.]\d\d?|\d\d?月\d\d?日)\b`)
	stableRe = regexp.MustCompile(`(?i)(偏好|喜欢|使用|负责|是|工作在|端口|开放|版本|部署|使用|默认|策略|结论|漏洞|focus|prefer|works|uses|runs|deployed|port|version|default|always|never)`)
	noiseRe  = regexp.MustCompile(`(?i)^(今天|刚才|现在|this|currently|just|正在|让我|请|帮我)`)
)

// Retain ingests raw content into a bank, applying Memory Defense, canonical
// entity/time extraction, deduplication and observation consolidation.
func (e *Engine) Retain(ctx context.Context, req RetainRequest) (RetainResult, error) {
	var out RetainResult
	if err := ctx.Err(); err != nil {
		return out, err
	}
	raw := strings.TrimSpace(req.Content)
	if raw == "" {
		return out, errors.New("empty content")
	}
	safe, redacted := RedactSecrets(raw)
	out.Redactions = redacted

	var candidates []Item
	if e.Extractor != nil {
		items, err := e.Extractor.Extract(ctx, safe)
		if err != nil {
			return out, fmt.Errorf("extractor: %w", err)
		}
		candidates = items
	} else {
		candidates = extractFacts(safe, req)
	}
	if len(candidates) == 0 {
		return out, nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.ensureBank(req.Bank)
	if err != nil {
		return out, err
	}
	now := e.now()
	ts := now
	if req.Timestamp != nil {
		ts = *req.Timestamp // ALMA: anchor to original message sent-at
	}
	for _, c := range candidates {
		content := strings.TrimSpace(c.Content)
		if content == "" {
			continue
		}
		content, _ = RedactSecrets(content)
		kind := c.Kind
		if kind == "" {
			kind = req.Kind
		}
		if kind == "" {
			kind = classifyKind(content)
		}
		dur := c.Durability
		if dur == "" {
			dur = req.Durability
		}
		if dur == "" {
			dur = Permanent
		}
		entities := c.Entities
		if len(entities) == 0 {
			entities = extractEntities(content)
		}
		tags := append([]string{}, req.Tags...)
		tags = append(tags, c.Tags...)
		if req.Context != "" {
			tags = append(tags, req.Context)
		}
		imp := c.Importance
		if imp <= 0 {
			imp = req.Importance
		}
		if imp <= 0 {
			imp = 0.5
		}
		// Exact dedup inside the bank (ALMA Layer 1).
		if existing := findExact(st, content); existing != nil {
			existing.ProofCount++
			existing.Confidence = min1(existing.Confidence + 0.05)
			existing.Importance = maxF(existing.Importance, imp)
			existing.UpdatedAt = now
			if err := e.persistItemLocked(st, existing); err != nil {
				return out, err
			}
			out.Updated = append(out.Updated, existing.ID)
			if obs := e.consolidateObservationLocked(st, existing, now); obs != "" {
				out.Observations = append(out.Observations, obs)
			}
			continue
		}
		it := &Item{
			ID:         newID(st.Config.ID, content, now),
			Bank:       st.Config.ID,
			Kind:       kind,
			Durability: dur,
			Content:    content,
			Origin:     orDefault(c.Origin, req.Origin),
			SourceID:   orDefault(c.SourceID, req.SourceID),
			Entities:   uniqueStrings(entities),
			Tags:       uniqueStrings(tags),
			Confidence: orDefaultConf(c.Confidence, 0.75),
			Importance: imp,
			CreatedAt:  ts,
			UpdatedAt:  now,
			LastAccess: now,
		}
		if dur == Temporary {
			exp := ts.Add(30 * 24 * time.Hour)
			it.ExpiresAt = &exp
		}
		it.Embedding = embedText(it.Content, e.EmbedDim)
		out.Superseded = append(out.Superseded, e.supersedeOlderLocked(st, it, now)...)
		st.Items[it.ID] = it
		if err := e.persistItemLocked(st, it); err != nil {
			return out, err
		}
		out.IDs = append(out.IDs, it.ID)
		if obs := e.consolidateObservationLocked(st, it, now); obs != "" {
			out.Observations = append(out.Observations, obs)
		}
	}
	return out, nil
}

// supersedeOlderLocked invalidates older claims contradicted by a newly retained
// fact. The old row is preserved in the archive (audit trail), never silently
// deleted, and excluded from live recall by SupersededBy.
func (e *Engine) supersedeOlderLocked(st *bankState, fresh *Item, now time.Time) []string {
	var superseded []string
	freshOpp := oppositionScore(fresh.Content)
	for _, old := range st.Items {
		if old.Archived || old.SupersededBy != "" || old.ID == fresh.ID || old.Kind == Observation {
			continue
		}
		if old.CreatedAt.After(fresh.CreatedAt) {
			continue
		}
		sim := max(cosine(fresh.Embedding, old.Embedding), tokenJaccard(fresh.Content, old.Content))
		if sim < 0.25 || oppositionScore(old.Content) == freshOpp {
			continue
		}
		old.SupersededBy = fresh.ID
		old.InvalidFrom = &now
		old.Archived = true
		old.ArchiveReason = "superseded"
		if err := e.persistItemLocked(st, old); err != nil {
			continue
		}
		superseded = append(superseded, old.ID)
	}
	return superseded
}

func oppositionScore(s string) int {
	l := lower(s)
	n := 0
	for _, cue := range opposeRe {
		if strings.Contains(l, cue) {
			n++
		}
	}
	return n
}

// findExact locates an active memory with identical normalized content.
func findExact(st *bankState, content string) *Item {
	key := strings.TrimSpace(content)
	for _, it := range st.Items {
		if !it.Archived && strings.TrimSpace(it.Content) == key {
			return it
		}
	}
	return nil
}

// consolidateObservationLocked implements Hindsight's observation refinement:
// near-identical facts strengthen an existing evidence-backed belief instead of
// silently overwriting it.
func (e *Engine) consolidateObservationLocked(st *bankState, it *Item, now time.Time) string {
	if it.Kind == Observation {
		return ""
	}
	q := embedText(it.Content, e.EmbedDim)
	for _, other := range st.Items {
		if other.ID == it.ID || other.Archived || other.Kind != Observation {
			continue
		}
		if cosine(q, embedText(other.Content, e.EmbedDim)) < 0.90 {
			continue
		}
		other.ProofCount++
		other.Evidence = uniqueStrings(append(other.Evidence, it.ID))
		other.Confidence = min1(other.Confidence + 0.04)
		other.UpdatedAt = now
		_ = e.persistItemLocked(st, other)
		return other.ID
	}
	return ""
}

// AfterTurn applies ALMA's quality-over-quantity after-turn extraction.
// Operations: add (with durability), delete (by substring), or NO_MEMORY.
type MemoryOp struct {
	Operation  string     `json:"operation"` // add | delete | no_memory
	Content    string     `json:"content"`
	Durability Durability `json:"durability,omitempty"`
}

func (e *Engine) AfterTurn(ctx context.Context, bank, transcript, sourceID string, ops []MemoryOp) (RetainResult, error) {
	var res RetainResult
	if len(ops) == 0 {
		return res, nil
	}
	e.mu.Lock()
	_, err := e.ensureBank(bank)
	e.mu.Unlock()
	if err != nil {
		return res, err
	}
	for _, op := range ops {
		switch strings.ToLower(op.Operation) {
		case "add":
			r, err := e.Retain(ctx, RetainRequest{
				Bank: bank, Content: op.Content, SourceID: sourceID,
				Durability: op.Durability, Origin: transcript,
			})
			if err != nil {
				return res, err
			}
			res.IDs = append(res.IDs, r.IDs...)
			res.Updated = append(res.Updated, r.Updated...)
			res.Redactions = append(res.Redactions, r.Redactions...)
		case "delete":
			deleted, err := e.DeleteByKeyword(bank, op.Content)
			if err != nil {
				return res, err
			}
			res.Updated = append(res.Updated, deleted...)
		}
	}
	return res, nil
}

// DeleteByKeyword handles explicit "forget about X" requests.
func (e *Engine) DeleteByKeyword(bank, keyword string) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.ensureBank(bank)
	if err != nil {
		return nil, err
	}
	kw := lower(keyword)
	var deleted []string
	for _, id := range sortedIDs(st.Items) {
		it := st.Items[id]
		if it.Archived || !strings.Contains(lower(it.Content), kw) {
			continue
		}
		it.Archived = true
		it.ArchiveReason = "user_delete"
		if err := e.persistItemLocked(st, it); err != nil {
			return deleted, err
		}
		deleted = append(deleted, id)
	}
	return deleted, nil
}

func extractFacts(raw string, req RetainRequest) []Item {
	lines := strings.Split(raw, "\n")
	var out []Item
	for _, line := range lines {
		for _, sent := range strings.Split(line, "。") {
			s := strings.TrimSpace(sent)
			if s == "" || len([]rune(s)) < 6 || noiseRe.MatchString(s) {
				continue
			}
			// Explicit retain keeps stable facts; quality filtering belongs to
			// AfterTurn, not to a user-issued retain command.
			if req.Kind == "" && req.Context == "" && !stableRe.MatchString(s) {
				continue
			}
			out = append(out, Item{Content: s})
			if len(out) >= 12 {
				return out
			}
		}
	}
	if len(out) == 0 {
		runes := []rune(strings.TrimSpace(raw))
		if len(runes) > 1000 {
			runes = runes[:1000]
		}
		out = append(out, Item{Content: string(runes)})
	}
	return out
}

func classifyKind(content string) Kind {
	l := lower(content)
	switch {
	case strings.Contains(l, "策略") || strings.Contains(l, "绕过") || strings.Contains(l, "有效") || strings.Contains(l, "strategy"):
		return Strategy
	case strings.Contains(l, "我") || strings.Contains(l, "执行") || strings.Contains(l, "尝试") || strings.Contains(l, "ran "):
		return Experience
	default:
		return WorldFact
	}
}

func extractEntities(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range entityRe.FindAllString(s, -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func min1(v float64) float64 { return min(1.0, max(0.0, v)) }
func maxF(a, b float64) float64 { return max(a, b) }
func orDefaultConf(v, def float64) float64 {
	if v <= 0 {
		return def
	}
	return min1(v)
}

// String renders a RetainResult for CLI/tool output.
func (r RetainResult) String() string {
	return fmt.Sprintf("retained=%d updated=%d observations=%d superseded=%d redactions=%v",
		len(r.IDs), len(r.Updated), len(r.Observations), len(r.Superseded), r.Redactions)
}
