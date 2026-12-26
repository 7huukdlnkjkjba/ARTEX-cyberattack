package memory

import (
	"context"
	"sort"
	"strings"
	"time"
)

// SleepSettings mirrors ALMA's MemorySleepService defaults.
type SleepSettings struct {
	Enabled                 bool    `json:"enabled"`
	TemporaryTTLDays        int     `json:"temporary_ttl_days"`
	SimilarityMergeThreshold float64 `json:"similarity_merge_threshold"`
	LLMMergeLow             float64 `json:"llm_merge_low"`
	MergeBatchSize          int     `json:"merge_batch_size"`
	DryRun                  bool    `json:"dry_run"`
}

func DefaultSleepSettings() SleepSettings {
	return SleepSettings{
		Enabled: true, TemporaryTTLDays: 30,
		SimilarityMergeThreshold: 0.95, LLMMergeLow: 0.75,
		MergeBatchSize: 20, DryRun: false,
	}
}

// Sleep performs one ALMA "memory sleep" consolidation cycle plus Hindsight
// observation synthesis. DryRun produces the exact same report without writes.
func (e *Engine) Sleep(ctx context.Context, bank string, cfg SleepSettings) (SleepReport, error) {
	rep := SleepReport{Bank: bank, DryRun: cfg.DryRun, StartedAt: e.now()}
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	if !cfg.Enabled {
		rep.EndedAt = e.now()
		return rep, nil
	}
	if cfg.TemporaryTTLDays <= 0 {
		cfg.TemporaryTTLDays = 30
	}
	if cfg.SimilarityMergeThreshold <= 0 {
		cfg.SimilarityMergeThreshold = 0.95
	}
	if cfg.LLMMergeLow <= 0 {
		cfg.LLMMergeLow = 0.75
	}
	if cfg.MergeBatchSize <= 0 {
		cfg.MergeBatchSize = 20
	}

	e.mu.Lock()
	st, err := e.ensureBank(bank)
	if err != nil {
		e.mu.Unlock()
		return rep, err
	}
	now := e.now()
	live := make([]*Item, 0, len(st.Items))
	for _, id := range sortedIDs(st.Items) {
		it := st.Items[id]
		if !it.Archived {
			live = append(live, it)
		}
	}
	rep.Examined = len(live)

	archive := func(it *Item, reason, mergedInto string) {
		rep.ArchivedIDs = append(rep.ArchivedIDs, it.ID)
		switch reason {
		case "exact_duplicate":
			rep.ExactDuplicates++
		case "expired":
			rep.Expired++
		case "superseded":
			rep.Superseded++
		case "similarity":
			rep.NearDuplicates++
		case "llm_merge":
			rep.Borderline++
		}
		if cfg.DryRun {
			return
		}
		it.Archived = true
		it.ArchiveReason = reason
		it.MergedInto = mergedInto
		_ = e.persistItemLocked(st, it)
	}

	// ---- Layer 1: rule-based (no LLM, no embeddings) ----
	seenContent := map[string]*Item{}
	for _, it := range live {
		if it.Archived {
			continue
		}
		key := strings.TrimSpace(it.Content)
		if prev, ok := seenContent[key]; ok {
			survivor, loser := survivorRank(prev, it)
			archive(loser, "exact_duplicate", survivor.ID)
			seenContent[key] = survivor
			continue
		}
		seenContent[key] = it
		if it.SupersededBy != "" {
			archive(it, "superseded", it.SupersededBy)
			continue
		}
		if it.ExpiresAt != nil && now.After(*it.ExpiresAt) {
			archive(it, "expired", "")
			continue
		}
		if it.Durability == Temporary {
			expired := false
			if now.Sub(it.CreatedAt) > time.Duration(cfg.TemporaryTTLDays)*24*time.Hour {
				expired = true
			}
			if expired {
				archive(it, "expired", "")
			}
		}
	}

	// ---- Layer 2: vector self-similarity clustering ----
	remaining := make([]*Item, 0, len(live))
	for _, it := range live {
		if !it.Archived && !(cfg.DryRun && contains(rep.ArchivedIDs, it.ID)) {
			remaining = append(remaining, it)
		}
	}
	clusters := map[string][]*Item{}
	for _, it := range remaining {
		placed := false
		for key, members := range clusters {
			if cosine(it.Embedding, members[0].Embedding) >= cfg.SimilarityMergeThreshold {
				clusters[key] = append(members, it)
				placed = true
				break
			}
		}
		if !placed {
			clusters[it.ID] = []*Item{it}
		}
	}
	var borderline [][]*Item
	for _, members := range clusters {
		if len(members) < 2 {
			continue
		}
		survivor := pickRepresentative(members)
		for _, m := range members {
			if m.ID == survivor.ID {
				continue
			}
			archive(m, "similarity", survivor.ID)
		}
	}
	// ---- Layer 3: borderline clusters (LLM hook or deterministic synthesis) ----
	remaining = remaining[:0]
	for _, it := range live {
		if !it.Archived && !(cfg.DryRun && contains(rep.ArchivedIDs, it.ID)) {
			remaining = append(remaining, it)
		}
	}
	for i := 0; i < len(remaining); i++ {
		for j := i + 1; j < len(remaining); j++ {
			a, b := remaining[i], remaining[j]
			sim := cosine(a.Embedding, b.Embedding)
			if sim >= cfg.LLMMergeLow && sim < cfg.SimilarityMergeThreshold {
				borderline = append(borderline, []*Item{a, b})
			}
		}
	}
	for _, cluster := range borderline {
		if len(cluster) > cfg.MergeBatchSize {
			cluster = cluster[:cfg.MergeBatchSize]
		}
		content, keep := "", true
		if e.Merger != nil {
			var err error
			content, keep, err = e.Merger.Merge(cluster)
			if err != nil {
				continue
			}
		}
		if !keep {
			continue
		}
		if strings.TrimSpace(content) == "" {
			content = "综合观察：" + pickRepresentative(cluster).Content
		}
		evidence := make([]string, 0, len(cluster))
		for _, m := range cluster {
			evidence = append(evidence, m.ID)
			archive(m, "llm_merge", "")
		}
		if cfg.DryRun {
			rep.TreatAndRetain++
			continue
		}
		now2 := e.now()
		obs := &Item{
			ID: newID(st.Config.ID, "obs:"+content, now2), Bank: st.Config.ID,
			Kind: Observation, Durability: Permanent, Content: content,
			Evidence: evidence, ProofCount: len(evidence),
			Confidence: 0.7, Importance: 0.7,
			CreatedAt: now2, UpdatedAt: now2, LastAccess: now2,
		}
		st.Items[obs.ID] = obs
		_ = e.persistItemLocked(st, obs)
		rep.Observations++
	}
	// Release the engine lock before lifecycle passes and page refresh:
	// Forget/Compress/Reflect acquire it again.
	e.mu.Unlock()
	forget, err := e.Forget(ctx, ForgetOptions{Bank: bank, DryRun: cfg.DryRun})
	if err == nil {
		rep.Forgotten = len(forget.Forgotten)
	}
	comp, err := e.Compress(ctx, CompressOptions{Bank: bank, DryRun: cfg.DryRun})
	if err == nil {
		rep.Compressed = len(comp.ArchivedIDs)
		rep.SummariesCreated = len(comp.Summaries)
	}
	if !cfg.DryRun {
		rep.PagesRefreshed, _ = e.RefreshPages(ctx, bank)
	}
	rep.EndedAt = e.now()
	return rep, nil
}

// survivorRank picks the higher-value memory when deduplicating (ALMA Layer 2).
func survivorRank(a, b *Item) (survivor, loser *Item) {
	if rank(a) >= rank(b) {
		return a, b
	}
	return b, a
}

func rank(it *Item) float64 {
	return it.Importance*0.5 + it.Confidence*0.3 +
		min1(float64(it.AccessCount)/20.0)*0.1 +
		min1(float64(it.ProofCount)/10.0)*0.1
}

func pickRepresentative(items []*Item) *Item {
	best := items[0]
	for _, it := range items[1:] {
		if rank(it) > rank(best) {
			best = it
		}
	}
	return best
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// SortHits is a small helper for callers that need score-descending output.
func SortHits(hits []RecallHit) {
	sort.Slice(hits, func(i, j int) bool { return hits[i].Score > hits[j].Score })
}
