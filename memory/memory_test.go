package memory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testEngine(t *testing.T) *Engine {
	t.Helper()
	root := filepath.Join(t.TempDir(), "memory")
	e, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRetainRecallMarkdownRoundTrip(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	ts := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	r, err := e.Retain(ctx, RetainRequest{
		Bank: "operator", Content: "用户偏好使用 Go 语言编写扫描器，默认端口 8787。",
		Timestamp: &ts, SourceID: "msg-1", Context: "preference",
	})
	if err != nil || len(r.IDs) != 1 {
		t.Fatalf("retain: %+v %v", r, err)
	}
	// Markdown file exists and has YAML frontmatter
	b, err := os.ReadFile(filepath.Join(e.root, "operator", "items", r.IDs[0]+".md"))
	if err != nil || !strings.HasPrefix(string(b), "---\n") {
		t.Fatalf("markdown missing: %v", err)
	}
	// Reopen from disk (fresh Engine) and recall
	e2, err := New(e.root)
	if err != nil {
		t.Fatal(err)
	}
	res, err := e2.Recall(ctx, RecallRequest{Bank: "operator", Query: "用户偏好 Go 扫描器"})
	if err != nil || len(res.Hits) == 0 {
		t.Fatalf("recall: %+v %v", res, err)
	}
	if res.Hits[0].Item.ID != r.IDs[0] {
		t.Fatalf("unexpected top hit %+v", res.Hits[0])
	}
	if !res.Hits[0].Item.CreatedAt.Equal(ts) {
		t.Fatalf("source timestamp lost: %v", res.Hits[0].Item.CreatedAt)
	}
	md, _ := e2.ExportBank("operator")
	if !strings.Contains(md, "Go 语言") {
		t.Fatal("export missing content")
	}
}

func TestRetainDefenseAndDedup(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	r1, err := e.Retain(ctx, RetainRequest{Bank: "b", Content: "API token = sk-abcdefghijklmnopqrstuvwxyz123456 用于服务认证"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.Redactions) == 0 {
		t.Fatal("redaction missing")
	}
	r2, err := e.Retain(ctx, RetainRequest{Bank: "b", Content: "API token = sk-abcdefghijklmnopqrstuvwxyz123456 用于服务认证"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.IDs) != 0 || len(r2.Updated) != 1 {
		t.Fatalf("dedup failed: %+v", r2)
	}
	st := e.banks["b"]
	for _, it := range st.Items {
		if strings.Contains(it.Content, "sk-abcdef") {
			t.Fatal("secret leaked into storage")
		}
	}
}

func TestReflectPageAndContradiction(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "目标服务 8787 端口默认开启，使用 Go 后端"})
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "目标服务 8787 端口已经关闭，禁止外部访问"})
	res, err := e.Reflect(ctx, ReflectRequest{Bank: "b", Query: "8787 端口状态", UpsertPage: "service-8787", PageQuestion: "8787 端口是什么状态？"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Superseded) != 1 || len(res.Contradictions) != 0 {
		t.Fatalf("expected newer fact to supersede older claim: superseded=%d contradictions=%d",
			len(res.Superseded), len(res.Contradictions))
	}
	if !strings.Contains(res.Markdown, "已被新证据覆盖") {
		t.Fatal("supersession not rendered in reflect markdown")
	}
	if res.Page == nil || res.Page.Revision != 1 {
		t.Fatal("mental model page not created")
	}
	p, err := e.GetPage("b", "service-8787")
	if err != nil || p.Revision != 1 {
		t.Fatalf("get page: %+v %v", p, err)
	}
	_, _ = e.Reflect(ctx, ReflectRequest{Bank: "b", Query: "8787 端口状态", UpsertPage: "service-8787", PageQuestion: "8787 端口是什么状态？"})
	p, _ = e.GetPage("b", "service-8787")
	if p.Revision != 2 {
		t.Fatalf("page revision not incremented: %d", p.Revision)
	}
}

func TestSleepAndStrategyFeedback(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	r1, _ := e.Retain(ctx, RetainRequest{Bank: "b", Content: "用户偏好使用 Go 语言编写扫描器"})
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "用户偏好用 Go 写扫描器，喜欢简洁的 CLI"})
	// Simulate a duplicate introduced by an external import/Markdown edit so
	// Sleep Layer 1 (exact-content dedup) has work to do.
	e.mu.Lock()
	st := e.banks["b"]
	dup := *st.Items[r1.IDs[0]]
	dup.ID = "b-imported-duplicate"
	st.Items[dup.ID] = &dup
	_ = e.persistItemLocked(st, &dup)
	e.mu.Unlock()
	cfg := DefaultSleepSettings()
	cfg.DryRun = true
	dry, err := e.Sleep(ctx, "b", cfg)
	if err != nil || dry.ExactDuplicates < 1 {
		t.Fatalf("dry sleep: %+v %v", dry, err)
	}
	cfg.DryRun = false
	rep, err := e.Sleep(ctx, "b", cfg)
	if err != nil || rep.ExactDuplicates < 1 {
		t.Fatalf("sleep: %+v %v", rep, err)
	}
	before := e.banks["b"].Config.Weights
	w, err := e.Feedback("b", "用户偏好 Go 扫描器", []string{r1.IDs[0]})
	if err != nil || w.Rounds != 1 || before.Semantic == 0 {
		t.Fatalf("feedback: %+v %v", w, err)
	}
	stats, err := e.Stats("b")
	if err != nil || stats.Items == 0 {
		t.Fatalf("stats: %+v %v", stats, err)
	}
}

func TestAfterTurnDelete(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "用户住在上海"})
	res, err := e.AfterTurn(ctx, "b", "transcript", "t1", []MemoryOp{
		{Operation: "delete", Content: "上海"},
	})
	if err != nil || len(res.Updated) != 1 {
		t.Fatalf("afterturn delete: %+v %v", res, err)
	}
	rec, _ := e.Recall(ctx, RecallRequest{Bank: "b", Query: "上海"})
	if len(rec.Hits) != 0 {
		t.Fatalf("deleted memory still recalled: %+v", rec.Hits)
	}
}
