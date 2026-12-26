package memory

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ReflectRequest is Hindsight's reflect input (deep reasoning, not lookup).
type ReflectRequest struct {
	Bank      string `json:"bank"`
	Query     string `json:"query"`
	Limit     int    `json:"limit,omitempty"`
	UpsertPage string `json:"upsert_page,omitempty"` // mental model name to refresh
	PageQuestion string `json:"page_question,omitempty"`
}

// Reflect gathers evidence, detects contradictions, applies bank disposition,
// optionally calls the configured Reasoner, and refreshes a mental-model page.
func (e *Engine) Reflect(ctx context.Context, req ReflectRequest) (ReflectResult, error) {
	out := ReflectResult{Bank: req.Bank, Query: req.Query}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.ensureBank(req.Bank)
	if err != nil {
		return out, err
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 12
	}
	hits := e.recallLocked(st, RecallRequest{Bank: req.Bank, Query: req.Query, Limit: limit, MaxTokens: 4000}, true)
	for _, h := range hits {
		out.Evidence = append(out.Evidence, h.Item)
	}
	out.Contradictions = detectContradictions(out.Evidence, st.Config.Disposition.Skepticism)
	out.Superseded = supersessionsFor(st, out.Evidence)
	answer := ""
	if e.Reasoner != nil {
		answer, err = e.Reasoner.Reflect(req.Query, out.Evidence, st.Config.Disposition)
		if err != nil {
			return out, err
		}
	}
	if strings.TrimSpace(answer) == "" {
		answer = deterministicReflect(req.Query, out.Evidence, out.Contradictions, st.Config.Disposition)
	}
	out.Answer = answer
	out.Markdown = renderReflectMarkdown(out, st.Config.Disposition)

	if req.UpsertPage != "" {
		page := &Page{
			Bank:     st.Config.ID,
			Name:     req.UpsertPage,
			Question: orDefault(req.PageQuestion, req.Query),
			Content:  answer,
			UpdatedAt: e.now(),
		}
		for _, it := range out.Evidence {
			page.SourceIDs = append(page.SourceIDs, it.ID)
		}
		if old, ok := st.Pages[page.Name]; ok {
			page.Revision = old.Revision + 1
		} else {
			page.Revision = 1
		}
		st.Pages[page.Name] = page
		if err := e.persistPageLocked(st, page); err != nil {
			return out, err
		}
		out.Page = page
	}
	return out, nil
}

// GetPage reads a settled mental-model page without retrieval or an LLM call.
func (e *Engine) GetPage(bank, name string) (*Page, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	st, ok := e.banks[bank]
	if !ok {
		return nil, fmt.Errorf("bank %q not found", bank)
	}
	p, ok := st.Pages[name]
	if !ok {
		return nil, fmt.Errorf("page %q not found", name)
	}
	cp := *p
	return &cp, nil
}

// ListPages returns all mental-model page names in a bank.
func (e *Engine) ListPages(bank string) ([]string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	st, ok := e.banks[bank]
	if !ok {
		return nil, fmt.Errorf("bank %q not found", bank)
	}
	return sortedIDs(st.Pages), nil
}

// Opposition cues used for contradiction detection (deterministic; no LLM).
var opposeRe = []string{
	"不是", "没有", "关闭", "禁用", "失败", "不存在", "不可", "never", "not ", "disabled", "false",
}

func detectContradictions(items []*Item, skepticism float64) []Contradiction {
	if skepticism <= 0 {
		return nil
	}
	var out []Contradiction
	for i := 0; i < len(items); i++ {
		for j := i + 1; j < len(items); j++ {
			a, b := items[i], items[j]
			sim := max(cosine(a.Embedding, b.Embedding), tokenJaccard(a.Content, b.Content))
			if sim < 0.25 {
				continue
			}
			la, lb := lower(a.Content), lower(b.Content)
			hitA, hitB := false, false
			for _, cue := range opposeRe {
				if strings.Contains(la, cue) {
					hitA = true
				}
				if strings.Contains(lb, cue) {
					hitB = true
				}
			}
			if hitA != hitB {
				out = append(out, Contradiction{
					A: a.Content, B: b.Content,
					ItemIDs:  []string{a.ID, b.ID},
					Severity: min1(sim * skepticism),
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

func tokenJaccard(a, b string) float64 {
	sa := map[string]bool{}
	for _, t := range tokenize(a) {
		sa[t] = true
	}
	sb := map[string]bool{}
	for _, t := range tokenize(b) {
		sb[t] = true
	}
	// Chinese character bigrams give overlap signal when word tokenization
	// splits different phrases that describe the same subject.
	addBigrams := func(s string, dst map[string]bool) {
		for _, run := range tokenRe.FindAllString(lower(s), -1) {
			r := []rune(run)
			for i := 0; i+1 < len(r); i++ {
				dst[string(r[i:i+2])] = true
			}
		}
	}
	addBigrams(a, sa)
	addBigrams(b, sb)
	if len(sa) == 0 || len(sb) == 0 {
		return 0
	}
	inter := 0
	for k := range sa {
		if sb[k] {
			inter++
		}
	}
	return float64(inter) / float64(len(sa)+len(sb)-inter)
}

func supersessionsFor(st *bankState, evidence []*Item) []Supersession {
	live := map[string]*Item{}
	for _, it := range evidence {
		live[it.ID] = it
	}
	var out []Supersession
	for _, it := range st.Items {
		if it.SupersededBy == "" {
			continue
		}
		if newer, ok := live[it.SupersededBy]; ok {
			at := it.CreatedAt
			if it.InvalidFrom != nil {
				at = *it.InvalidFrom
			}
			out = append(out, Supersession{
				OldID: it.ID, Old: it.Content,
				NewID: newer.ID, New: newer.Content, At: at,
			})
		}
	}
	return out
}

func deterministicReflect(query string, items []*Item, contradictions []Contradiction, d Disposition) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 深度反思：%s\n\n", strings.TrimSpace(query))
	if len(items) == 0 {
		b.WriteString("当前银行没有足够证据支撑结论；建议先 `retain` 相关事实或经验。\n")
		return b.String()
	}
	if d.Literalism >= 0.5 {
		b.WriteString("## 逐条证据（原话优先）\n\n")
		for i, it := range items {
			fmt.Fprintf(&b, "%d. [%s/%s] %s", i+1, it.Kind, it.Durability, it.Content)
			if it.Origin != "" {
				fmt.Fprintf(&b, " — 出处：%s", it.Origin)
			}
			b.WriteString("\n")
		}
	} else {
		b.WriteString("## 综合判断\n\n")
		kinds := map[Kind][]string{}
		for _, it := range items {
			kinds[it.Kind] = append(kinds[it.Kind], it.Content)
		}
		for _, kind := range []Kind{Observation, WorldFact, Experience, Strategy} {
			if len(kinds[kind]) == 0 {
				continue
			}
			fmt.Fprintf(&b, "### %s（%d 条）\n", kind, len(kinds[kind]))
			for _, c := range kinds[kind] {
				fmt.Fprintf(&b, "- %s\n", c)
			}
			b.WriteString("\n")
		}
	}
	if len(contradictions) > 0 {
		b.WriteString("## 矛盾与待核实\n\n")
		for _, c := range contradictions {
			fmt.Fprintf(&b, "- (严重度 %.2f) 「%s」 vs 「%s」\n", c.Severity, c.A, c.B)
		}
		b.WriteString("\n")
	}
	if d.Empathy >= 0.5 {
		b.WriteString("> 反思结论基于可追溯证据；不确定项已保留为待核实，而不是静默覆盖。\n")
	}
	return b.String()
}

func renderReflectMarkdown(r ReflectResult, d Disposition) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- disposition: skepticism=%.2f literalism=%.2f empathy=%.2f -->\n\n",
		d.Skepticism, d.Literalism, d.Empathy)
	b.WriteString(r.Answer)
	b.WriteString("\n\n## 证据链\n\n")
	for _, it := range r.Evidence {
		fmt.Fprintf(&b, "- `%s` [%s] conf=%.2f evidence=%v : %s\n",
			it.ID, it.Kind, it.Confidence, it.Evidence, it.Content)
	}
	if len(r.Superseded) > 0 {
		b.WriteString("\n## 已被新证据覆盖（归档留痕）\n\n")
		for _, s := range r.Superseded {
			fmt.Fprintf(&b, "- `%s` 「%s」 → `%s` 「%s」 (%s)\n",
				s.OldID, s.Old, s.NewID, s.New, s.At.Format(time.RFC3339))
		}
	}
	return b.String()
}

// RefreshPages deterministically updates all mental-model pages from current
// bank evidence (Hindsight background page refresh).
func (e *Engine) RefreshPages(ctx context.Context, bank string) (int, error) {
	e.mu.RLock()
	pages := map[string]Page{}
	if st, ok := e.banks[bank]; ok {
		for k, p := range st.Pages {
			pages[k] = *p
		}
	}
	e.mu.RUnlock()
	n := 0
	for name, p := range pages {
		if _, err := e.Reflect(ctx, ReflectRequest{
			Bank: bank, Query: p.Question, UpsertPage: name, PageQuestion: p.Question,
		}); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// TouchAccess records that a memory was explicitly used (for ALMA survivor rank).
func (e *Engine) TouchAccess(bank, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.ensureBank(bank)
	if err != nil {
		return err
	}
	it, ok := st.Items[id]
	if !ok {
		return fmt.Errorf("memory %q not found", id)
	}
	it.AccessCount++
	it.LastAccess = time.Now().UTC()
	return e.persistItemLocked(st, it)
}
