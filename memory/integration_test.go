package memory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeMerger struct{ called int }

func (m *fakeMerger) Merge(cluster []*Item) (string, bool, error) {
	m.called++
	return "综合观察：" + cluster[0].Content, true, nil
}

func TestFeedbackPersistsAndEvolvesWeights(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "ALMA 睡眠巩固每天凌晨三点合并重复记忆"})
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "operator 偏好使用 Markdown 阅读记忆"})
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "目标服务开放 8787 端口"})
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "Hindsight 的 reflect 会检测证据矛盾"})
	rec, err := e.Recall(ctx, RecallRequest{Bank: "b", Query: "ALMA 睡眠巩固", Limit: 4})
	if err != nil || len(rec.Hits) == 0 {
		t.Fatalf("recall: %+v %v", rec, err)
	}
	before := rec.Weights
	after, err := e.Feedback("b", "ALMA 睡眠巩固", []string{rec.Hits[0].Item.ID})
	if err != nil || after.Rounds != 1 {
		t.Fatalf("feedback: %+v %v", after, err)
	}
	if before.Semantic == after.Semantic && before.Keyword == after.Keyword &&
		before.Graph == after.Graph && before.Temporal == after.Temporal {
		t.Fatal("weights did not evolve")
	}
	// Reload from Markdown bank.md and confirm persistence.
	e2, err := New(e.root)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := e2.Stats("b")
	if err != nil || st2.Weights.Rounds != 1 {
		t.Fatalf("weights not persisted: %+v %v", st2, err)
	}
}

func TestSleepLayer2Layer3AndDryRun(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "事实一：扫描器默认端口 8787"})
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "事实二：扫描器默认端口 8787（补充）"})
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "事实三：用户偏好 Go 语言"})

	// Craft deterministic embeddings to exercise Layer 2 (cos >= 0.95)
	// and Layer 3 (0.75 <= cos < 0.95) without depending on hash collisions.
	e.mu.Lock()
	st := e.banks["b"]
	items := make([]*Item, 0, len(st.Items))
	for _, id := range sortedIDs(st.Items) {
		items = append(items, st.Items[id])
	}
	// items[0] and items[1] near-duplicates; items[1] and items[2] borderline.
	v := make([]float64, e.EmbedDim)
	v[0], v[1], v[2] = 1, 0, 0
	items[0].Embedding = append([]float64{}, v...)
	v2 := make([]float64, e.EmbedDim)
	v2[0], v2[1], v2[2] = 0.99, 0.14, 0
	items[1].Embedding = append([]float64{}, v2...)
	v3 := make([]float64, e.EmbedDim)
	v3[0], v3[1], v3[2] = 0.85, 0.52, 0
	items[2].Embedding = append([]float64{}, v3...)
	e.mu.Unlock()

	cfg := DefaultSleepSettings()
	cfg.DryRun = true
	dry, err := e.Sleep(ctx, "b", cfg)
	if err != nil || len(dry.ArchivedIDs) == 0 {
		t.Fatalf("dry run produced no proposals: %+v %v", dry, err)
	}
	// DryRun must not mutate live items or create observation pages.
	e.mu.RLock()
	for _, it := range e.banks["b"].Items {
		if it.Archived {
			e.mu.RUnlock()
			t.Fatalf("dry run archived %s", it.ID)
		}
	}
	e.mu.RUnlock()
	if dry.Observations != 0 || dry.PagesRefreshed != 0 {
		t.Fatalf("dry run wrote observations/pages: %+v", dry)
	}
	merger := &fakeMerger{}
	e.Merger = merger
	cfg.DryRun = false
	rep, err := e.Sleep(ctx, "b", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rep.NearDuplicates < 1 || rep.Observations < 1 || merger.called == 0 {
		t.Fatalf("sleep layers incomplete: %+v merger=%d", rep, merger.called)
	}
}

func TestSleepExpiresTemporary(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "临时任务：周五前完成临时扫描", Durability: Temporary})
	e.mu.Lock()
	for _, it := range e.banks["b"].Items {
		past := e.now().Add(-48 * time.Hour)
		it.ExpiresAt = &past
		it.CreatedAt = past
	}
	e.mu.Unlock()
	rep, err := e.Sleep(ctx, "b", DefaultSleepSettings())
	if err != nil || rep.Expired != 1 {
		t.Fatalf("expired not archived: %+v %v", rep, err)
	}
}

func TestBankIsolationAndDefensePatterns(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	_, _ = e.Retain(ctx, RetainRequest{Bank: "a", Content: "目标 A 使用 Nginx 1.24"})
	_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: "目标 B 使用 Apache 2.4"})
	ra, _ := e.Recall(ctx, RecallRequest{Bank: "a", Query: "Apache"})
	for _, h := range ra.Hits {
		if strings.Contains(h.Item.Content, "Apache") {
			t.Fatal("cross-bank leakage")
		}
	}
	secret := "凭据 password=SuperSecret123 与 JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"
	red, hits := RedactSecrets(secret)
	if len(hits) < 2 || strings.Contains(red, "SuperSecret123") || strings.Contains(red, "eyJhbGci") {
		t.Fatalf("defense incomplete: %s %v", red, hits)
	}
}

func TestExternalMarkdownEditReload(t *testing.T) {
	e := testEngine(t)
	_, _ = e.Retain(context.Background(), RetainRequest{Bank: "b", Content: "初始事实：服务在 8080"})
	e.mu.RLock()
	anyID := sortedIDs(e.banks["b"].Items)[0]
	e.mu.RUnlock()
	manual := `---
id: "b-manual-edit"
bank: "b"
kind: "world_fact"
durability: "permanent"
confidence: 0.9
importance: 0.8
access_count: 0
created_at: "2026-12-25T00:00:00Z"
updated_at: "2026-12-25T00:00:00Z"
source_id: "manual"
entities: "nginx"
tags: "operator"
evidence: ""
---
人工通过 Markdown 追加的事实：网关使用 Nginx
`
	if err := os.WriteFile(filepath.Join(e.root, "b", "items", "b-manual-edit.md"), []byte(manual), 0o640); err != nil {
		t.Fatal(err)
	}
	_ = anyID
	e2, err := New(e.root)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := e2.Stats("b")
	if st.Items != 2 {
		t.Fatalf("external markdown not loaded: %+v", st)
	}
	res, _ := e2.Recall(context.Background(), RecallRequest{Bank: "b", Query: "Nginx 网关"})
	if len(res.Hits) == 0 || res.Hits[0].Item.ID != "b-manual-edit" {
		t.Fatalf("external markdown not recalled: %+v", res.Hits)
	}
}

func TestRecallTokenBudget(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		_, _ = e.Retain(ctx, RetainRequest{Bank: "b", Content: fmt.Sprintf("事实 %d：独立的安全扫描经验与端口指纹 %d", i, 8000+i)})
	}
	res, _ := e.Recall(ctx, RecallRequest{Bank: "b", Query: "安全扫描 端口", Limit: 10, MaxTokens: 3})
	if len(res.Hits) > 3 {
		t.Fatalf("token budget ignored: %d hits", len(res.Hits))
	}
}

func TestExpiredAndStaleNeverOutrankFresh(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(-200 * 24 * time.Hour)
	rOld, err := e.Retain(ctx, RetainRequest{
		Bank: "b", Content: "目标服务 8787 端口默认开启，使用 Go 后端", Timestamp: &old,
	})
	if err != nil {
		t.Fatal(err)
	}
	rNew, err := e.Retain(ctx, RetainRequest{
		Bank: "b", Content: "目标服务 8787 端口已经关闭，禁止外部访问",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rNew.Superseded) != 1 || rNew.Superseded[0] != rOld.IDs[0] {
		t.Fatalf("older fact not superseded: %+v", rNew)
	}
	rec, _ := e.Recall(ctx, RecallRequest{Bank: "b", Query: "8787 端口状态", Limit: 5})
	if len(rec.Hits) != 1 || rec.Hits[0].Item.ID != rNew.IDs[0] {
		t.Fatalf("stale fact still live: %+v", rec.Hits)
	}
	// Expired temporary memory is excluded from recall even before sleep runs.
	rTmp, _ := e.Retain(ctx, RetainRequest{
		Bank: "b", Content: "临时记录：周五前开放的 9999 测试端口", Durability: Temporary,
	})
	e.mu.Lock()
	past := e.now().Add(-time.Hour)
	e.banks["b"].Items[rTmp.IDs[0]].ExpiresAt = &past
	e.mu.Unlock()
	rec2, _ := e.Recall(ctx, RecallRequest{Bank: "b", Query: "9999 测试端口", Limit: 5})
	for _, h := range rec2.Hits {
		if h.Item.ID == rTmp.IDs[0] {
			t.Fatal("expired memory surfaced in recall")
		}
	}
	// Superseded evidence remains archived with provenance.
	e.mu.RLock()
	archived := e.banks["b"].Items[rOld.IDs[0]]
	e.mu.RUnlock()
	if !archived.Archived || archived.ArchiveReason != "superseded" || archived.SupersededBy != rNew.IDs[0] {
		t.Fatalf("archive provenance missing: %+v", archived)
	}
}

func TestHumanLikeRecallCompressForget(t *testing.T) {
	e := testEngine(t)
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	e.Now = func() time.Time { return clock }
	ctx := context.Background()

	// Four related fading facts about Nginx (importance 0.5 -> strength 52d).
	var ids []string
	for i := 0; i < 4; i++ {
		r, _ := e.Retain(ctx, RetainRequest{
			Bank: "b", Content: fmt.Sprintf("Nginx 配置事实 %d：上游超时与反向代理缓冲参数", i),
			Importance: 0.5,
		})
		ids = append(ids, r.IDs[0])
	}
	// One low-importance fact that should decay into forgetting.
	rFade, _ := e.Retain(ctx, RetainRequest{
		Bank: "b", Content: "临时笔记：某次调试的无关细节", Importance: 0.2,
	})
	// Give the Nginx cluster stronger encoding (S=140d) so after 140 days its
	// retention ~= 0.37: below compression threshold 0.55, above forgetting 0.12.
	e.mu.Lock()
	for _, id := range ids {
		e.banks["b"].Items[id].Strength = 140
		_ = e.persistItemLocked(e.banks["b"], e.banks["b"].Items[id])
	}
	e.mu.Unlock()
	// Advance 140 days: S=140 -> R=0.368 (compress); S=29 -> R=0.008 (forget).
	clock = clock.Add(140 * 24 * time.Hour)

	forgetDry, err := e.Forget(ctx, ForgetOptions{Bank: "b", DryRun: true})
	if err != nil || len(forgetDry.Forgotten) == 0 {
		t.Fatalf("forget dry-run: %+v %v", forgetDry, err)
	}
	compDry, err := e.Compress(ctx, CompressOptions{Bank: "b", DryRun: true})
	if err != nil || compDry.Groups == 0 {
		t.Fatalf("compress dry-run: %+v %v", compDry, err)
	}
	// Nothing written in dry-run.
	e.mu.RLock()
	for _, id := range append(ids, rFade.IDs[0]) {
		if e.banks["b"].Items[id].Archived {
			e.mu.RUnlock()
			t.Fatalf("dry-run archived %s", id)
		}
	}
	e.mu.RUnlock()

	forget, err := e.Forget(ctx, ForgetOptions{Bank: "b"})
	if err != nil || len(forget.Forgotten) == 0 {
		t.Fatalf("forget: %+v %v", forget, err)
	}
	comp, err := e.Compress(ctx, CompressOptions{Bank: "b"})
	if err != nil || len(comp.Summaries) == 0 || len(comp.ArchivedIDs) < 2 {
		t.Fatalf("compress: %+v %v", comp, err)
	}
	e.mu.RLock()
	faded := e.banks["b"].Items[rFade.IDs[0]]
	orig := e.banks["b"].Items[ids[0]]
	summary := e.banks["b"].Items[comp.Summaries[0]]
	e.mu.RUnlock()
	if !faded.Archived || faded.ArchiveReason != "forgotten:decayed" {
		t.Fatalf("faded memory not forgotten: %+v", faded)
	}
	if !orig.Archived || orig.ArchiveReason != "compressed" || orig.MergedInto != summary.ID {
		t.Fatalf("compression provenance missing: %+v", orig)
	}
	if summary.CompressionLevel != 1 || len(summary.Evidence) < 2 {
		t.Fatalf("summary shape: %+v", summary)
	}
	rec, _ := e.Recall(ctx, RecallRequest{Bank: "b", Query: "Nginx 配置", Limit: 5})
	if len(rec.Hits) == 0 || rec.Hits[0].Item.ID != summary.ID {
		t.Fatalf("compressed summary not recalled: %+v", rec.Hits)
	}
	// Reminiscence: recall already reinforced the summary once; Remember adds one more.
	before := summary.Strength
	if _, err := e.Remember("b", summary.ID); err != nil {
		t.Fatal(err)
	}
	e.mu.RLock()
	after := e.banks["b"].Items[summary.ID]
	e.mu.RUnlock()
	if after.Strength <= before || after.RecallCount < 2 {
		t.Fatalf("reminiscence failed: before=%.2f after=%.2f count=%d", before, after.Strength, after.RecallCount)
	}
}

func TestConcurrentRetainRecallStats(t *testing.T) {
	e := testEngine(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ctx := context.Background()
			_, err := e.Retain(ctx, RetainRequest{Bank: "b", Content: fmt.Sprintf("并发事实 %d：端口 %d 使用 Go 服务", n, 9000+n)})
			if err != nil {
				t.Errorf("retain: %v", err)
			}
			_, err = e.Recall(ctx, RecallRequest{Bank: "b", Query: "Go 服务"})
			if err != nil {
				t.Errorf("recall: %v", err)
			}
			_, err = e.Stats("b")
			if err != nil {
				t.Errorf("stats: %v", err)
			}
		}(i)
	}
	wg.Wait()
	st, _ := e.Stats("b")
	if st.Items < 8 {
		t.Fatalf("lost concurrent writes: %+v", st)
	}
}
