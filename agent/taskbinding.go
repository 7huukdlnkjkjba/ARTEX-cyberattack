package agent

import (
	"context"
	"sync/atomic"
)

// TaskBinding is the mutable "current task" slot of a task-less run.
//
// The chat-page runner (ChatAgent) is task-independent: its domain tools are
// injected from the server-level registry, whose ToolSet.taskID is 0 and shared
// by every conversation. When such an agent calls spawn_task, the task it just
// created becomes the task those tools should act on (add_task_scope,
// insert_assets, list_assets ...). Writing that id onto the shared ToolSet
// would leak across conversations and race with concurrent chats, so the
// binding rides on the run context instead: spawn_task writes it, and the
// tools read it as the fallback when their ToolSet has no taskID of its own.
// Task-bound agents (planner / worker / mainagent) never install a binding —
// their ToolSet.taskID is authoritative and is left untouched.
type TaskBinding struct{ id atomic.Int64 }

// NewTaskBinding returns an unbound binding (id 0).
func NewTaskBinding() *TaskBinding { return &TaskBinding{} }

// Set records id as the run's current task.
func (b *TaskBinding) Set(id int64) { b.id.Store(id) }

// ID returns the bound task id (0 when none).
func (b *TaskBinding) ID() int64 { return b.id.Load() }

type taskBindingKey struct{}

// WithTaskBinding attaches b to ctx. A nil binding is a no-op.
func WithTaskBinding(ctx context.Context, b *TaskBinding) context.Context {
	if b == nil {
		return ctx
	}
	return context.WithValue(ctx, taskBindingKey{}, b)
}

// TaskBindingFrom returns the TaskBinding attached to ctx (nil when none).
func TaskBindingFrom(ctx context.Context) *TaskBinding {
	b, _ := ctx.Value(taskBindingKey{}).(*TaskBinding)
	return b
}

// BindActiveTask records id as the current task of a task-less run. Returns
// true when a binding was present and updated; task-bound runs (no binding in
// ctx) return false and keep their own ToolSet.taskID.
func BindActiveTask(ctx context.Context, id int64) bool {
	if id <= 0 {
		return false
	}
	b := TaskBindingFrom(ctx)
	if b == nil {
		return false
	}
	b.Set(id)
	return true
}

// effectiveTaskID is the task a tool call belongs to: the ToolSet's own taskID
// when bound, otherwise the run-scoped TaskBinding (the task created by
// spawn_task in this chat conversation), otherwise 0.
func (t *ToolSet) effectiveTaskID(ctx context.Context) int64 {
	if t.taskID > 0 {
		return t.taskID
	}
	if b := TaskBindingFrom(ctx); b != nil {
		return b.ID()
	}
	return 0
}
