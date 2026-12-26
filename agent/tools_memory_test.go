package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/memory"
)

func TestMemoryToolsIntegration(t *testing.T) {
	eng, err := memory.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "test")
	ts.SetMemoryEngine(eng)
	ctx := context.Background()

	// nil engine guard
	empty := NewToolSet(nil, "test")
	res, err := empty.memoryRecallTool().Call(ctx, json.RawMessage(`{"query":"x"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("nil engine guard failed: %+v %v", res, err)
	}

	ret := ts.memoryRetainTool().Call
	r, err := ret(ctx, json.RawMessage(`{"bank":"t","content":"用户偏好 Go 与 Markdown 记忆"}`), nil)
	if err != nil || r.IsError {
		t.Fatalf("memory_retain: %+v %v", r, err)
	}
	var retained struct {
		IDs []string `json:"ids"`
	}
	if err := json.Unmarshal([]byte(r.Flatten()), &retained); err != nil || len(retained.IDs) != 1 {
		t.Fatalf("retain payload: %s %v", r.Flatten(), err)
	}

	r, err = ts.memoryRecallTool().Call(ctx, json.RawMessage(`{"bank":"t","query":"Go Markdown"}`), nil)
	if err != nil || r.IsError {
		t.Fatalf("memory_recall: %+v %v", r, err)
	}
	var recalled struct {
		Hits []memory.RecallHit `json:"hits"`
	}
	if err := json.Unmarshal([]byte(r.Flatten()), &recalled); err != nil || len(recalled.Hits) == 0 {
		t.Fatalf("recall payload: %s %v", r.Flatten(), err)
	}

	r, err = ts.memoryReflectTool().Call(ctx, json.RawMessage(`{"bank":"t","query":"偏好","upsert_page":"profile"}`), nil)
	if err != nil || r.IsError || !strings.Contains(r.Flatten(), "深度反思") {
		t.Fatalf("memory_reflect: %+v %v", r, err)
	}

	r, err = ts.memoryFeedbackTool().Call(ctx, json.RawMessage(`{"bank":"t","query":"Go Markdown","useful_ids":["`+retained.IDs[0]+`"]}`), nil)
	if err != nil || r.IsError || !strings.Contains(r.Flatten(), `"rounds":1`) {
		t.Fatalf("memory_feedback: %s %v", r.Flatten(), err)
	}

	r, err = ts.memoryRememberTool().Call(ctx, json.RawMessage(`{"bank":"t","id":"`+retained.IDs[0]+`"}`), nil)
	if err != nil || r.IsError || !strings.Contains(r.Flatten(), `"strength":`) {
		t.Fatalf("memory_remember: %s %v", r.Flatten(), err)
	}
	r, err = ts.memoryCompressTool().Call(ctx, json.RawMessage(`{"bank":"t","dry_run":true}`), nil)
	if err != nil || r.IsError || !strings.Contains(r.Flatten(), `"dry_run":true`) {
		t.Fatalf("memory_compress: %s %v", r.Flatten(), err)
	}
	r, err = ts.memoryForgetTool().Call(ctx, json.RawMessage(`{"bank":"t","dry_run":true}`), nil)
	if err != nil || r.IsError || !strings.Contains(r.Flatten(), `"dry_run":true`) {
		t.Fatalf("memory_forget: %s %v", r.Flatten(), err)
	}
}

func TestMemoryToolsSeededInCatalog(t *testing.T) {
	seeds := BuiltinToolSeeds()
	want := map[string]bool{
		"memory_retain": true, "memory_recall": true,
		"memory_reflect": true, "memory_feedback": true,
		"memory_forget": true, "memory_compress": true, "memory_remember": true,
	}
	for _, s := range seeds {
		delete(want, s.Key)
	}
	if len(want) != 0 {
		t.Fatalf("missing catalog seeds: %v", want)
	}
}
