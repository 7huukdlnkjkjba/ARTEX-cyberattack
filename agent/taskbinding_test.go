package agent

import (
	"context"
	"testing"
)

func TestEffectiveTaskIDFallsBackToRunBinding(t *testing.T) {
	// Server-level registry ToolSet: taskID=0, shared by chat agents.
	shared := NewToolSet(nil, "")
	if got := shared.effectiveTaskID(context.Background()); got != 0 {
		t.Fatalf("unbound ctx: effectiveTaskID=%d, want 0", got)
	}
	b := NewTaskBinding()
	ctx := WithTaskBinding(context.Background(), b)
	if !BindActiveTask(ctx, 9) {
		t.Fatal("BindActiveTask on a bound ctx returned false")
	}
	if got := shared.effectiveTaskID(ctx); got != 9 {
		t.Fatalf("after spawn_task: effectiveTaskID=%d, want 9", got)
	}
	// Another conversation's ctx (own binding) must not see task 9.
	other := WithTaskBinding(context.Background(), NewTaskBinding())
	if got := shared.effectiveTaskID(other); got != 0 {
		t.Fatalf("other conversation leaked task: %d", got)
	}
}

func TestTaskBoundToolSetKeepsOwnTaskID(t *testing.T) {
	// mainagent/planner/worker: taskID set explicitly, no binding in ctx.
	ts := NewToolSet(nil, "human")
	ts.SetTaskID(5)
	if BindActiveTask(context.Background(), 9) {
		t.Fatal("task-bound run should not accept a run-scoped binding")
	}
	if got := ts.effectiveTaskID(context.Background()); got != 5 {
		t.Fatalf("effectiveTaskID=%d, want 5", got)
	}
	// Even if a binding is present, the explicit taskID wins.
	ctx := WithTaskBinding(context.Background(), NewTaskBinding())
	BindActiveTask(ctx, 9)
	if got := ts.effectiveTaskID(ctx); got != 5 {
		t.Fatalf("explicit taskID overridden: %d", got)
	}
}
