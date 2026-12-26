// Package memory is ARTEX's long-term cognitive memory system.
//
// It combines:
//   - Hindsight's retain / recall / reflect architecture with world facts,
//     experiences, observations, mental-model pages and memory banks;
//   - ALMA's two-layer storage (vector + Markdown archive), after-turn
//     extraction, daily "memory sleep" consolidation and strategy feedback;
//   - openclaw-memory's human-readable Markdown plane with YAML frontmatter
//     and machine-optimizable indices.
//
// Everything is stored as ordinary Markdown files plus a JSON index so a human
// can read/edit every memory with a text editor while the engine maintains
// embeddings, rankings, evidence chains and adaptive strategy weights.
package memory

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kind mirrors Hindsight's biomimetic memory types plus ALMA's operational ones.
type Kind string

const (
	WorldFact    Kind = "world_fact"    // facts about the world / target
	Experience   Kind = "experience"    // agent's own execution experience
	Observation  Kind = "observation"   // consolidated, evidence-backed belief
	Strategy     Kind = "strategy"      // learned tactic that worked (or failed)
	MentalModel  Kind = "mental_model"  // standing answer, rendered as a page
)

// Durability mirrors ALMA's permanent/temporary distinction.
type Durability string

const (
	Permanent Durability = "permanent"
	Temporary Durability = "temporary"
)

// Item is one memory unit, persisted as a Markdown file with YAML frontmatter.
type Item struct {
	ID          string     `json:"id"`
	Bank        string     `json:"bank"`
	Kind        Kind       `json:"kind"`
	Durability  Durability `json:"durability"`
	Content     string     `json:"content"`
	Origin      string     `json:"origin,omitempty"`      // original source quote
	SourceID    string     `json:"source_id,omitempty"`   // source thread/task/message id
	Entities    []string   `json:"entities,omitempty"`
	Tags        []string   `json:"tags,omitempty"`
	Evidence    []string   `json:"evidence,omitempty"`    // supporting memory IDs
	ProofCount  int        `json:"proof_count,omitempty"` // observations: supporting evidence count
	Confidence  float64    `json:"confidence"`            // 0..1
	Importance  float64    `json:"importance"`            // 0..1 (survivor rank)
	AccessCount int        `json:"access_count"`
	// Human-like consolidation: strength S (in days) and last recall drive
	// Ebbinghaus retention R = exp(-days / S); recalling reinforces S.
	Strength         float64   `json:"strength"`
	RecallCount      int       `json:"recall_count"`
	LastRecalled     time.Time `json:"last_recalled"`
	CompressionLevel int       `json:"compression_level,omitempty"` // 0 raw, 1 compressed summary, 2 page
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastAccess  time.Time  `json:"last_access"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Archived    bool       `json:"archived,omitempty"`
	ArchiveReason string   `json:"archive_reason,omitempty"`
	MergedInto  string     `json:"merged_into,omitempty"`
	SupersededBy string    `json:"superseded_by,omitempty"` // newer evidence invalidated this claim
	InvalidFrom *time.Time `json:"invalid_from,omitempty"`
	Embedding   []float64  `json:"embedding,omitempty"`   // deterministic hashed bag-of-words
}

// Page is a Hindsight mental model / living document, rendered as Markdown.
type Page struct {
	Bank       string    `json:"bank"`
	Name       string    `json:"name"`
	Question   string    `json:"question"`
	Content    string    `json:"content"`
	SourceIDs  []string  `json:"source_ids,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
	Revision   int       `json:"revision"`
}

// Disposition traits shape Reflect's reasoning style (Hindsight bank traits).
type Disposition struct {
	Skepticism float64 `json:"skepticism"` // 0..1: how strongly contradictions are weighted
	Literalism float64 `json:"literalism"` // 0..1: prefer exact quotes over synthesis
	Empathy    float64 `json:"empathy"`    // 0..1: operator-style vs terse style
}

// StrategyWeights are adapted by ALMA-style feedback (meta-learning loop).
type StrategyWeights struct {
	Semantic  float64 `json:"semantic"`
	Keyword   float64 `json:"keyword"`
	Graph     float64 `json:"graph"`
	Temporal  float64 `json:"temporal"`
	UpdatedAt time.Time `json:"updated_at"`
	Rounds    int     `json:"rounds"`
}

func DefaultStrategyWeights() StrategyWeights {
	return StrategyWeights{
		Semantic: 1.0, Keyword: 1.0, Graph: 1.0, Temporal: 1.0,
		UpdatedAt: time.Now().UTC(),
	}
}

func (w StrategyWeights) Clone() StrategyWeights {
	w.UpdatedAt = time.Now().UTC()
	return w
}

// BankConfig is persisted as <bank>/bank.md (human-readable YAML frontmatter).
type BankConfig struct {
	ID          string          `json:"id"`
	Disposition Disposition     `json:"disposition"`
	Weights     StrategyWeights `json:"weights"`
	MaxItems    int             `json:"max_items"`
	ForgettingThreshold  float64 `json:"forgetting_threshold"`  // default 0.12
	CompressionThreshold float64 `json:"compression_threshold"` // default 0.55
}

// RecallHit is one ranked result with per-strategy provenance.
type RecallHit struct {
	Item       *Item              `json:"item"`
	Score      float64            `json:"score"`
	RRF        float64            `json:"rrf"`
	Strategies map[string]float64 `json:"strategies"`
	Why        string             `json:"why"`
}

// ReflectResult is a deep synthesis over recalled evidence.
type ReflectResult struct {
	Bank          string      `json:"bank"`
	Query         string      `json:"query"`
	Answer        string      `json:"answer"`
	Markdown      string      `json:"markdown"`
	Evidence       []*Item       `json:"evidence"`
	Contradictions []Contradiction `json:"contradictions,omitempty"`
	Superseded     []Supersession `json:"superseded,omitempty"`
	Page          *Page       `json:"page,omitempty"`
}

// Contradiction is a pair of evidence-backed claims that disagree.
type Contradiction struct {
	A        string   `json:"a"`
	B        string   `json:"b"`
	ItemIDs  []string `json:"item_ids"`
	Severity float64  `json:"severity"`
}

// Supersession records an older claim invalidated by newer evidence.
type Supersession struct {
	OldID   string `json:"old_id"`
	Old     string `json:"old"`
	NewID   string `json:"new_id"`
	New     string `json:"new"`
	At      time.Time `json:"at"`
}

// SleepReport records one ALMA memory-sleep consolidation cycle.
type SleepReport struct {
	Bank             string    `json:"bank"`
	DryRun           bool      `json:"dry_run"`
	StartedAt        time.Time `json:"started_at"`
	EndedAt          time.Time `json:"ended_at"`
	Examined         int       `json:"examined"`
	ExactDuplicates  int       `json:"exact_duplicates"`
	Expired          int       `json:"expired"`
	Superseded       int       `json:"superseded"`
	NearDuplicates   int       `json:"near_duplicates"`
	Borderline       int       `json:"borderline"`
	Observations     int       `json:"observations"`
	PagesRefreshed   int       `json:"pages_refreshed"`
	Forgotten        int       `json:"forgotten"`
	Compressed       int       `json:"compressed"`
	SummariesCreated int       `json:"summaries_created"`
	ArchivedIDs      []string  `json:"archived_ids,omitempty"`
	TreatAndRetain   int       `json:"treat_and_retain"`
}

// CompressReport records one hierarchical compression pass (raw -> summary).
type CompressReport struct {
	Bank        string   `json:"bank"`
	DryRun      bool     `json:"dry_run"`
	Summaries   []string `json:"summaries,omitempty"`
	ArchivedIDs []string `json:"archived_ids,omitempty"`
	Groups      int      `json:"groups"`
}

// ForgetReport records graded forgetting (decay + semantic eviction).
type ForgetReport struct {
	Bank        string   `json:"bank"`
	DryRun      bool     `json:"dry_run"`
	Forgotten   []string `json:"forgotten,omitempty"`
	Threshold   float64  `json:"threshold"`
}

// Engine owns a set of banks guarded by a single mutex; all files are written
// atomically (temp file + rename) so external editors never see partial YAML.
type Engine struct {
	mu       sync.RWMutex
	root     string
	banks    map[string]*bankState
	EmbedDim int
	// Extractor / Reasoner / Merger are optional LLM hooks. When nil the engine
	// uses deterministic rule-based implementations so it works offline.
	Extractor Extractor
	Reasoner  Reasoner
	Merger    Merger
	Now       func() time.Time
}

type bankState struct {
	Config BankConfig
	Items  map[string]*Item
	Pages  map[string]*Page
}

// Extractor turns raw input into candidate memory items (Hindsight retain path).
type Extractor interface {
	Extract(ctx context.Context, raw string) ([]Item, error)
}

// Reasoner performs deep reflection over supplied evidence (Hindsight reflect).
type Reasoner interface {
	Reflect(query string, evidence []*Item, disp Disposition) (string, error)
}

// Merger decides keep/merge/drop for borderline clusters (ALMA sleep Layer 3).
type Merger interface {
	Merge(cluster []*Item) (content string, keep bool, err error)
}

// DefaultDisposition returns balanced traits for a bank.
func DefaultDisposition() Disposition {
	return Disposition{Skepticism: 0.5, Literalism: 0.4, Empathy: 0.5}
}

// sortedIDs returns deterministic key order for stable Markdown/index output.
func sortedIDs[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
