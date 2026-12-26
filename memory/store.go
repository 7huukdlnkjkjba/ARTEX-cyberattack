package memory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultRoot is the on-disk Markdown memory plane.
var DefaultRoot = filepath.Join(os.TempDir(), "artex-memory")

// New opens (or creates) a memory engine rooted at root.
func New(root string) (*Engine, error) {
	if strings.TrimSpace(root) == "" {
		root = DefaultRoot
	}
	e := &Engine{
		root:     filepath.Clean(root),
		banks:    map[string]*bankState{},
		EmbedDim: 128,
		Now:      func() time.Time { return time.Now().UTC() },
	}
	if err := os.MkdirAll(e.root, 0o750); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(e.root)
	if err != nil {
		return nil, err
	}
	for _, ent := range entries {
		if !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		if err := e.loadBank(ent.Name()); err != nil {
			return nil, fmt.Errorf("load bank %s: %w", ent.Name(), err)
		}
	}
	return e, nil
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now().UTC()
}

func safeBank(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, `/\`) {
		return "", errors.New("invalid bank id")
	}
	return id, nil
}

func (e *Engine) bankDir(bank string) string { return filepath.Join(e.root, bank) }

func (e *Engine) ensureBank(bank string) (*bankState, error) {
	id, err := safeBank(bank)
	if err != nil {
		return nil, err
	}
	if st, ok := e.banks[id]; ok {
		return st, nil
	}
	for _, sub := range []string{"items", "pages", "archive"} {
		if err := os.MkdirAll(filepath.Join(e.bankDir(id), sub), 0o750); err != nil {
			return nil, err
		}
	}
	st := &bankState{
		Config: BankConfig{
			ID: id, Disposition: DefaultDisposition(),
			Weights: DefaultStrategyWeights(), MaxItems: 5000,
			ForgettingThreshold: 0.12, CompressionThreshold: 0.55,
		},
		Items: map[string]*Item{},
		Pages: map[string]*Page{},
	}
	if b, err := os.ReadFile(filepath.Join(e.bankDir(id), "bank.md")); err == nil {
		meta, _ := parseFrontmatter(string(b))
		if v, ok := meta["disposition"]; ok {
			var d Disposition
			if json.Unmarshal([]byte(v), &d) == nil {
				st.Config.Disposition = d
			}
		}
		if v, ok := meta["weights"]; ok {
			var w StrategyWeights
			if json.Unmarshal([]byte(v), &w) == nil {
				st.Config.Weights = w
			}
		}
		if v, ok := meta["forgetting_threshold"]; ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
				st.Config.ForgettingThreshold = f
			}
		}
		if v, ok := meta["compression_threshold"]; ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
				st.Config.CompressionThreshold = f
			}
		}
	}
	e.banks[id] = st
	if err := e.saveBankConfigLocked(st); err != nil {
		return nil, err
	}
	return st, nil
}

func (e *Engine) loadBank(bank string) error {
	st, err := e.ensureBank(bank)
	if err != nil {
		return err
	}
	for _, sub := range []string{"items", "archive"} {
		files, err := os.ReadDir(filepath.Join(e.bankDir(bank), sub))
		if err != nil {
			return err
		}
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".md") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(e.bankDir(bank), sub, f.Name()))
			if err != nil {
				return err
			}
			it, err := parseItemMarkdown(string(raw))
			if err != nil {
				continue
			}
			if it.Bank == "" {
				it.Bank = bank
			}
			st.Items[it.ID] = it
		}
	}
	pages, err := os.ReadDir(filepath.Join(e.bankDir(bank), "pages"))
	if err == nil {
		for _, f := range pages {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".md") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(e.bankDir(bank), "pages", f.Name()))
			if err != nil {
				continue
			}
			p, err := parsePageMarkdown(string(raw))
			if err != nil {
				continue
			}
			if p.Bank == "" {
				p.Bank = bank
			}
			st.Pages[p.Name] = p
		}
	}
	return nil
}

// atomicWrite writes via a sibling temp file then renames, so external readers
// never observe half-written Markdown.
func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// ---------------------------------------------------------------------------
// Markdown plane (openclaw-memory style: YAML frontmatter + readable body)
// ---------------------------------------------------------------------------

func fmQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func fmUnquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var out string
		if json.Unmarshal([]byte(s), &out) == nil {
			return out
		}
		return s[1 : len(s)-1]
	}
	return s
}

func parseFrontmatter(text string) (map[string]string, string) {
	meta := map[string]string{}
	if !strings.HasPrefix(text, "---\n") {
		return meta, text
	}
	rest := text[4:]
	end := strings.Index(rest, "\n---\n")
	if end < 0 {
		return meta, text
	}
	block := rest[:end]
	body := rest[end+5:]
	for _, line := range strings.Split(block, "\n") {
		if i := strings.Index(line, ": "); i > 0 {
			meta[strings.TrimSpace(line[:i])] = fmUnquote(line[i+2:])
		}
	}
	return meta, body
}

func renderItemMarkdown(it *Item) string {
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "id: %s\n", fmQuote(it.ID))
	fmt.Fprintf(&b, "bank: %s\n", fmQuote(it.Bank))
	fmt.Fprintf(&b, "kind: %s\n", fmQuote(string(it.Kind)))
	fmt.Fprintf(&b, "durability: %s\n", fmQuote(string(it.Durability)))
	fmt.Fprintf(&b, "confidence: %s\n", strconv.FormatFloat(it.Confidence, 'f', 4, 64))
	fmt.Fprintf(&b, "importance: %s\n", strconv.FormatFloat(it.Importance, 'f', 4, 64))
	fmt.Fprintf(&b, "access_count: %d\n", it.AccessCount)
	fmt.Fprintf(&b, "strength: %s\n", strconv.FormatFloat(it.Strength, 'f', 4, 64))
	fmt.Fprintf(&b, "recall_count: %d\n", it.RecallCount)
	fmt.Fprintf(&b, "last_recalled: %s\n", fmQuote(it.LastRecalled.Format(time.RFC3339Nano)))
	fmt.Fprintf(&b, "compression_level: %d\n", it.CompressionLevel)
	fmt.Fprintf(&b, "created_at: %s\n", fmQuote(it.CreatedAt.Format(time.RFC3339Nano)))
	fmt.Fprintf(&b, "updated_at: %s\n", fmQuote(it.UpdatedAt.Format(time.RFC3339Nano)))
	fmt.Fprintf(&b, "source_id: %s\n", fmQuote(it.SourceID))
	fmt.Fprintf(&b, "entities: %s\n", fmQuote(strings.Join(it.Entities, ",")))
	fmt.Fprintf(&b, "tags: %s\n", fmQuote(strings.Join(it.Tags, ",")))
	fmt.Fprintf(&b, "evidence: %s\n", fmQuote(strings.Join(it.Evidence, ",")))
	if it.ExpiresAt != nil {
		fmt.Fprintf(&b, "expires_at: %s\n", fmQuote(it.ExpiresAt.Format(time.RFC3339Nano)))
	}
	if it.Archived {
		fmt.Fprintf(&b, "archived: true\n")
		fmt.Fprintf(&b, "archive_reason: %s\n", fmQuote(it.ArchiveReason))
		fmt.Fprintf(&b, "merged_into: %s\n", fmQuote(it.MergedInto))
	}
	if it.SupersededBy != "" {
		fmt.Fprintf(&b, "superseded_by: %s\n", fmQuote(it.SupersededBy))
	}
	if it.InvalidFrom != nil {
		fmt.Fprintf(&b, "invalid_from: %s\n", fmQuote(it.InvalidFrom.Format(time.RFC3339Nano)))
	}
	b.WriteString("---\n\n")
	b.WriteString(strings.TrimSpace(it.Content))
	b.WriteString("\n")
	if it.Origin != "" {
		b.WriteString("\n> 原始出处：")
		b.WriteString(strings.TrimSpace(it.Origin))
		b.WriteString("\n")
	}
	return b.String()
}

func parseItemMarkdown(text string) (*Item, error) {
	meta, body := parseFrontmatter(text)
	id := fmUnquote(meta["id"])
	if id == "" {
		return nil, errors.New("memory markdown missing id")
	}
	it := &Item{
		ID:         id,
		Bank:       fmUnquote(meta["bank"]),
		Kind:       Kind(orDefault(fmUnquote(meta["kind"]), string(WorldFact))),
		Durability: Durability(orDefault(fmUnquote(meta["durability"]), string(Permanent))),
		SourceID:   fmUnquote(meta["source_id"]),
		Archived:   meta["archived"] == "true",
		ArchiveReason: fmUnquote(meta["archive_reason"]),
		MergedInto: fmUnquote(meta["merged_into"]),
		SupersededBy: fmUnquote(meta["superseded_by"]),
		Entities:   splitCSV(fmUnquote(meta["entities"])),
		Tags:       splitCSV(fmUnquote(meta["tags"])),
		Evidence:   splitCSV(fmUnquote(meta["evidence"])),
	}
	it.Confidence, _ = strconv.ParseFloat(meta["confidence"], 64)
	it.Importance, _ = strconv.ParseFloat(meta["importance"], 64)
	it.AccessCount, _ = strconv.Atoi(meta["access_count"])
	it.Strength, _ = strconv.ParseFloat(meta["strength"], 64)
	it.RecallCount, _ = strconv.Atoi(meta["recall_count"])
	it.CompressionLevel, _ = strconv.Atoi(meta["compression_level"])
	if v := fmUnquote(meta["last_recalled"]); v != "" {
		it.LastRecalled, _ = time.Parse(time.RFC3339Nano, v)
	}
	if v := fmUnquote(meta["created_at"]); v != "" {
		it.CreatedAt, _ = time.Parse(time.RFC3339Nano, v)
	}
	if v := fmUnquote(meta["updated_at"]); v != "" {
		it.UpdatedAt, _ = time.Parse(time.RFC3339Nano, v)
	}
	if v := fmUnquote(meta["expires_at"]); v != "" {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			it.ExpiresAt = &t
		}
	}
	if v := fmUnquote(meta["invalid_from"]); v != "" {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			it.InvalidFrom = &t
		}
	}
	body = strings.TrimSpace(body)
	if idx := strings.LastIndex(body, "\n> 原始出处："); idx >= 0 {
		it.Origin = strings.TrimSpace(body[idx+len("\n> 原始出处："):])
		body = strings.TrimSpace(body[:idx])
	}
	it.Content = body
	return it, nil
}

func renderPageMarkdown(p *Page) string {
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "bank: %s\n", fmQuote(p.Bank))
	fmt.Fprintf(&b, "name: %s\n", fmQuote(p.Name))
	fmt.Fprintf(&b, "question: %s\n", fmQuote(p.Question))
	fmt.Fprintf(&b, "source_ids: %s\n", fmQuote(strings.Join(p.SourceIDs, ",")))
	fmt.Fprintf(&b, "updated_at: %s\n", fmQuote(p.UpdatedAt.Format(time.RFC3339Nano)))
	fmt.Fprintf(&b, "revision: %d\n", p.Revision)
	b.WriteString("---\n\n")
	b.WriteString(strings.TrimSpace(p.Content))
	b.WriteString("\n")
	return b.String()
}

func parsePageMarkdown(text string) (*Page, error) {
	meta, body := parseFrontmatter(text)
	name := fmUnquote(meta["name"])
	if name == "" {
		return nil, errors.New("page markdown missing name")
	}
	p := &Page{
		Bank: fmUnquote(meta["bank"]), Name: name,
		Question: fmUnquote(meta["question"]),
		SourceIDs: splitCSV(fmUnquote(meta["source_ids"])),
		Content: strings.TrimSpace(body),
	}
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, fmUnquote(meta["updated_at"]))
	p.Revision, _ = strconv.Atoi(meta["revision"])
	return p, nil
}

func (e *Engine) saveBankConfigLocked(st *bankState) error {
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "id: %s\n", fmQuote(st.Config.ID))
	fmt.Fprintf(&b, "disposition: %s\n", fmQuote(mustJSON(st.Config.Disposition)))
	fmt.Fprintf(&b, "weights: %s\n", fmQuote(mustJSON(st.Config.Weights)))
	fmt.Fprintf(&b, "max_items: %d\n", st.Config.MaxItems)
	fmt.Fprintf(&b, "forgetting_threshold: %s\n", strconv.FormatFloat(st.Config.ForgettingThreshold, 'f', 4, 64))
	fmt.Fprintf(&b, "compression_threshold: %s\n", strconv.FormatFloat(st.Config.CompressionThreshold, 'f', 4, 64))
	b.WriteString("---\n\n# Memory Bank\n\n")
	fmt.Fprintf(&b, "银行 %s 的元学习权重与反思倾向（机器读 frontmatter，人读正文）。\n", st.Config.ID)
	return atomicWrite(filepath.Join(e.bankDir(st.Config.ID), "bank.md"), []byte(b.String()))
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (e *Engine) persistItemLocked(st *bankState, it *Item) error {
	if it.Strength <= 0 {
		it.Strength = 14 + 76*it.Importance // 14..90 days initial strength
	}
	if it.LastRecalled.IsZero() {
		it.LastRecalled = it.CreatedAt
	}
	it.Embedding = embedText(it.Content, e.EmbedDim)
	sub := "items"
	if it.Archived {
		sub = "archive"
	}
	return atomicWrite(filepath.Join(e.bankDir(st.Config.ID), sub, it.ID+".md"), []byte(renderItemMarkdown(it)))
}

func (e *Engine) persistPageLocked(st *bankState, p *Page) error {
	return atomicWrite(filepath.Join(e.bankDir(st.Config.ID), "pages", slug(p.Name)+".md"), []byte(renderPageMarkdown(p)))
}

// ---------------------------------------------------------------------------
// Memory Defense (Hindsight-style secret/PII redaction before storage)
// ---------------------------------------------------------------------------

var defensePatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"openai_key", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`)},
	{"aws_key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"bearer", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-]{20,}`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{"password", regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|secret)\s*[=:]\s*[^\s,;]{6,}`)},
	{"email", regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)},
}

// RedactSecrets applies per-bank Memory Defense before content reaches storage.
func RedactSecrets(content string) (string, []string) {
	var hits []string
	for _, p := range defensePatterns {
		if p.re.MatchString(content) {
			hits = append(hits, p.name)
			content = p.re.ReplaceAllString(content, "[REDACTED:"+p.name+"]")
		}
	}
	return content, hits
}

// ---------------------------------------------------------------------------
// Deterministic hashed bag-of-words embedding (offline; swappable via EmbedDim)
// ---------------------------------------------------------------------------

var tokenRe = regexp.MustCompile(`[\p{L}\p{N}_]+`)

func tokenize(s string) []string {
	raw := tokenRe.FindAllString(lower(s), -1)
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		if len([]rune(t)) >= 2 {
			out = append(out, t)
		}
	}
	return out
}

// embedText builds a signed feature-hashed bag-of-words vector with L2 norm.
// CJK uses character bigrams in addition to word tokens so Chinese recall works
// without an external tokenizer or embedding model.
func embedText(s string, dim int) []float64 {
	if dim <= 0 {
		dim = 128
	}
	v := make([]float64, dim)
	terms := tokenize(s)
	runes := []rune(lower(s))
	for i := 0; i+1 < len(runes); i++ {
		if runes[i] != ' ' && runes[i+1] != ' ' {
			terms = append(terms, string(runes[i:i+2]))
		}
	}
	for _, t := range terms {
		sum := sha256.Sum256([]byte(t))
		idx := int(sum[0]<<4|sum[1]>>4) % dim
		sign := 1.0
		if sum[2]&1 == 1 {
			sign = -1.0
		}
		v[idx] += sign
	}
	var norm float64
	for _, x := range v {
		norm += x * x
	}
	norm = math.Sqrt(norm)
	if norm > 0 {
		for i := range v {
			v[i] /= norm
		}
	}
	return v
}

func cosine(a, b []float64) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	var dot float64
	for i := 0; i < n; i++ {
		dot += a[i] * b[i]
	}
	return dot
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func slug(s string) string {
	parts := tokenize(s)
	if len(parts) == 0 {
		return "page"
	}
	if len(parts) > 6 {
		parts = parts[:6]
	}
	return strings.Join(parts, "-")
}

func newID(bank string, content string, now time.Time) string {
	sum := sha256.Sum256([]byte(bank + "|" + now.Format(time.RFC3339Nano) + "|" + content))
	return bank[:min(8, len(bank))] + "-" + hex.EncodeToString(sum[:8])
}

// ExportBank renders an entire bank as a single human-readable Markdown file.
func (e *Engine) ExportBank(bank string) (string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	id, err := safeBank(bank)
	if err != nil {
		return "", err
	}
	st, ok := e.banks[id]
	if !ok {
		return "", fmt.Errorf("bank %q not found", id)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Memory Bank: %s\n\n", id)
	fmt.Fprintf(&b, "Items: %d | Pages: %d | Weights: %s\n\n", len(st.Items), len(st.Pages), mustJSON(st.Config.Weights))
	for _, id := range sortedIDs(st.Items) {
		it := st.Items[id]
		if it.Archived {
			continue
		}
		fmt.Fprintf(&b, "## %s [%s/%s]\n\n%s\n\n", it.ID, it.Kind, it.Durability, it.Content)
	}
	for _, name := range sortedIDs(st.Pages) {
		p := st.Pages[name]
		fmt.Fprintf(&b, "## Page: %s (rev %d)\n\nQ: %s\n\n%s\n\n", p.Name, p.Revision, p.Question, p.Content)
	}
	return b.String(), nil
}

// Stats is a compact operational summary for status/hints.
type Stats struct {
	Bank       string   `json:"bank"`
	Items      int      `json:"items"`
	Pages      int      `json:"pages"`
	ByKind     map[string]int `json:"by_kind"`
	Weights    StrategyWeights `json:"weights"`
}

func (e *Engine) Stats(bank string) (Stats, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	id, err := safeBank(bank)
	if err != nil {
		return Stats{}, err
	}
	st, ok := e.banks[id]
	if !ok {
		return Stats{Bank: id, ByKind: map[string]int{}}, nil
	}
	s := Stats{Bank: id, Pages: len(st.Pages), ByKind: map[string]int{}, Weights: st.Config.Weights}
	for _, it := range st.Items {
		if it.Archived {
			continue
		}
		s.Items++
		s.ByKind[string(it.Kind)]++
	}
	return s, nil
}
