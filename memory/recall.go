package memory

import (
	"context"
	"math"
	"sort"
	"strings"
	"time"
)

// RecallRequest is Hindsight's recall input with ALMA two-layer controls.
type RecallRequest struct {
	Bank       string    `json:"bank"`
	Query      string    `json:"query"`
	Limit      int       `json:"limit,omitempty"`
	MaxTokens  int       `json:"max_tokens,omitempty"`
	Since      *time.Time `json:"since,omitempty"`
	Until      *time.Time `json:"until,omitempty"`
	Kinds      []Kind    `json:"kinds,omitempty"`
	IncludeArchived bool  `json:"include_archived,omitempty"`
}

// RecallResponse carries ranked hits plus the strategies that produced them.
type RecallResponse struct {
	Bank    string      `json:"bank"`
	Query   string      `json:"query"`
	Hits    []RecallHit `json:"hits"`
	Weights StrategyWeights `json:"weights"`
}

const rrfK = 60.0

// Recall runs Hindsight's four parallel retrieval strategies (semantic,
// keyword/BM25, entity graph, temporal), fuses them with weighted RRF, then
// reranks by evidence quality and trims to the token budget.
func (e *Engine) Recall(ctx context.Context, req RecallRequest) (RecallResponse, error) {
	out := RecallResponse{Bank: req.Bank, Query: req.Query}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.ensureBank(req.Bank)
	if err != nil {
		return out, err
	}
	hits := e.recallLocked(st, req, true)
	out.Hits = hits
	out.Weights = st.Config.Weights
	return out, nil
}

func (e *Engine) recallLocked(st *bankState, req RecallRequest, touch bool) []RecallHit {
	limit := req.Limit
	if limit <= 0 {
		limit = 8
	}
	q := strings.TrimSpace(req.Query)
	now := e.now()
	qVec := embedText(q, e.EmbedDim)
	qTerms := tokenize(q)
	qEntities := map[string]bool{}
	for _, ent := range extractEntities(q) {
		qEntities[lower(ent)] = true
	}
	// IDF over live bank items for BM25-like keyword scoring.
	df := map[string]int{}
	pool := make([]*Item, 0, len(st.Items))
	for _, id := range sortedIDs(st.Items) {
		it := st.Items[id]
		if it.Archived && !req.IncludeArchived {
			continue
		}
		if req.Since != nil && it.CreatedAt.Before(*req.Since) {
			continue
		}
		if req.Until != nil && it.CreatedAt.After(*req.Until) {
			continue
		}
		if it.SupersededBy != "" || (it.InvalidFrom != nil && !now.Before(*it.InvalidFrom)) {
			continue
		}
		if it.ExpiresAt != nil && now.After(*it.ExpiresAt) {
			continue // expired memory never outranks a fresh correction
		}
		if len(req.Kinds) > 0 && !hasKind(req.Kinds, it.Kind) {
			continue
		}
		pool = append(pool, it)
		seen := map[string]bool{}
		for _, t := range uniqueStrings(tokenize(it.Content + " " + strings.Join(it.Tags, " ") + " " + strings.Join(it.Entities, " "))) {
			if !seen[t] {
				seen[t] = true
				df[t]++
			}
		}
	}
	n := float64(max(1, len(pool)))
	w := st.Config.Weights
	type rankMap map[string]float64
	sem, kw, graph, temp := rankMap{}, rankMap{}, rankMap{}, rankMap{}
	termFreq := map[string]map[string]int{}
	for _, it := range pool {
		tf := map[string]int{}
		for _, t := range tokenize(it.Content + " " + strings.Join(it.Tags, " ")) {
			tf[t]++
		}
		termFreq[it.ID] = tf
		sem[it.ID] = cosine(qVec, it.Embedding)
		var bm float64
		for _, t := range qTerms {
			f := float64(tf[t])
			if f == 0 {
				continue
			}
			idf := math.Log(1 + (n-float64(df[t])+0.5)/(float64(df[t])+0.5))
			bm += idf * (f * 2.2) / (f + 1.2)
		}
		if len(qTerms) > 0 {
			kw[it.ID] = bm / float64(len(qTerms))
		}
		var entHits int
		for _, ent := range it.Entities {
			if qEntities[lower(ent)] {
				entHits++
			}
		}
		if entHits > 0 {
			graph[it.ID] = float64(entHits) / float64(max(1, len(it.Entities)))
		}
		if req.Since != nil || req.Until != nil {
			temp[it.ID] = 1.0
		} else {
			age := e.now().Sub(it.CreatedAt).Hours() / 24.0
			temp[it.ID] = math.Exp(-age / 180.0) // 180-day recency half-life
		}
	}
	// Merge four ranked lists with weighted reciprocal rank fusion.
	rrfScore := map[string]float64{}
	stratScore := map[string]map[string]float64{}
	for name, list := range map[string]rankMap{"semantic": sem, "keyword": kw, "graph": graph, "temporal": temp} {
		weight := map[string]float64{"semantic": w.Semantic, "keyword": w.Keyword, "graph": w.Graph, "temporal": w.Temporal}[name]
		if weight <= 0 {
			continue
		}
		ids := make([]string, 0, len(list))
		for id, v := range list {
			if v > 0 {
				ids = append(ids, id)
			}
		}
		sort.Slice(ids, func(i, j int) bool {
			if list[ids[i]] == list[ids[j]] {
				return ids[i] < ids[j]
			}
			return list[ids[i]] > list[ids[j]]
		})
		for rank, id := range ids {
			contrib := weight / (rrfK + float64(rank+1))
			rrfScore[id] += contrib
			if stratScore[id] == nil {
				stratScore[id] = map[string]float64{}
			}
			stratScore[id][name] = contrib
		}
	}
	byID := map[string]*Item{}
	for _, it := range pool {
		byID[it.ID] = it
	}
	out := make([]RecallHit, 0, len(rrfScore))
	for id, rrf := range rrfScore {
		it := byID[id]
		// Cross-encoder-like quality rerank: evidence, confidence, importance
		// and human-like retention R = exp(-days / strength), reinforced by recall.
		quality := 0.6 + 0.25*it.Confidence + 0.15*it.Importance
		if it.Kind == Observation {
			quality += 0.08 * min1(float64(it.ProofCount)/5.0)
		}
		quality *= 0.25 + 0.75*it.Retention(now)
		if it.Archived {
			quality *= 0.5
		}
		out = append(out, RecallHit{
			Item: it, RRF: rrf, Score: rrf * quality,
			Strategies: stratScore[id], Why: explainStrategies(stratScore[id]),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score == out[j].Score {
			return out[i].Item.ID < out[j].Item.ID
		}
		return out[i].Score > out[j].Score
	})
	// Token budget trim.
	budget := req.MaxTokens
	if budget <= 0 {
		budget = 2000
	}
	tokens := 0
	kept := make([]RecallHit, 0, limit)
	for _, h := range out {
		if len(kept) >= limit {
			break
		}
		cost := len(tokenize(h.Item.Content))
		if len(kept) > 0 && tokens+cost > budget {
			continue
		}
		kept = append(kept, h)
		tokens += cost
		if touch {
			h.Item.Reinforce(now)
			_ = e.persistItemLocked(st, h.Item)
		}
	}
	return kept
}

func explainStrategies(m map[string]float64) string {
	keys := sortedIDs(m)
	names := make([]string, 0, len(keys))
	for _, k := range keys {
		names = append(names, k)
	}
	return strings.Join(names, "+")
}

func hasKind(kinds []Kind, k Kind) bool {
	for _, v := range kinds {
		if v == k {
			return true
		}
	}
	return false
}

// Feedback implements ALMA's strategy evolution (meta-learning): given the
// items an operator/model marked useful for a query, each retrieval strategy's
// weight is updated from its precision@K, with multiplicative bounds.
func (e *Engine) Feedback(bank, query string, usefulIDs []string) (StrategyWeights, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.ensureBank(bank)
	if err != nil {
		return st.Config.Weights, err
	}
	useful := map[string]bool{}
	for _, id := range usefulIDs {
		useful[id] = true
	}
	hits := e.recallLocked(st, RecallRequest{Bank: bank, Query: query, Limit: 10}, false)
	if len(hits) == 0 {
		return st.Config.Weights, nil
	}
	w := st.Config.Weights.Clone()
	eta := 0.35
	type strat struct{ key string; ptr *float64 }
	strats := []strat{
		{"semantic", &w.Semantic}, {"keyword", &w.Keyword},
		{"graph", &w.Graph}, {"temporal", &w.Temporal},
	}
	baseline := float64(len(useful)) / float64(max(1, len(hits)))
	for _, s := range strats {
		var seen, good float64
		for _, h := range hits {
			if _, ok := h.Strategies[s.key]; ok {
				seen++
				if useful[h.Item.ID] {
					good++
				}
			}
		}
		if seen == 0 {
			continue
		}
		prec := good / seen
		*s.ptr = clamp(*s.ptr*math.Exp(eta*(prec-baseline)), 0.25, 4.0)
	}
	w.UpdatedAt = e.now()
	w.Rounds++
	st.Config.Weights = w
	if err := e.saveBankConfigLocked(st); err != nil {
		return w, err
	}
	return w, nil
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
