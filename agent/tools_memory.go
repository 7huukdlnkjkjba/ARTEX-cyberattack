package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/memory"
	actool "github.com/Autumn-27/norma/tool"
)

// SetMemoryEngine wires the long-term cognitive memory engine onto this ToolSet.
// nil disables the memory tools (catalog seed constructs a nil-safe ToolSet).
func (t *ToolSet) SetMemoryEngine(m *memory.Engine) { t.mem = m }

func (t *ToolSet) memoryTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.memoryRetainTool(), t.memoryRecallTool(), t.memoryReflectTool(), t.memoryFeedbackTool(),
		t.memoryForgetTool(), t.memoryCompressTool(), t.memoryRememberTool(),
	}
}

func (t *ToolSet) needMemory(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.mem == nil {
			return actool.Errorf(fmt.Sprintf("%s: memory engine not wired", name)), nil
		}
		return run(ctx, in)
	}
}

type memoryRetainArgs struct {
	Bank       string `json:"bank"`
	Content    string `json:"content"`
	Context    string `json:"context,omitempty"`
	SourceID   string `json:"source_id,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Durability string `json:"durability,omitempty"`
	Importance float64 `json:"importance,omitempty"`
}

func (t *ToolSet) memoryRetainTool() actool.CoreTool {
	return writeTool("memory_retain",
		"Hindsight retain：把稳定事实/经验/策略写入长期记忆银行（Markdown 可读 + 向量索引）。自动做密钥脱敏与去重；bank 缺省为 default。",
		obj(map[string]any{
			"bank": str("记忆银行 id，缺省 default"),
			"content": str("要长期记忆的内容"),
			"context": str("上下文标签（可选）"),
			"source_id": str("来源任务/会话/消息 id（可选）"),
			"kind": str("world_fact|experience|observation|strategy（可选，自动分类）"),
			"durability": str("permanent|temporary（可选）"),
			"importance": map[string]any{"type": "number", "description": "重要度 0..1（可选）"},
		}, "content"),
		t.needMemory("memory_retain", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a memoryRetainArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Bank == "" {
				a.Bank = "default"
			}
			r, err := t.mem.Retain(ctx, memory.RetainRequest{
				Bank: a.Bank, Content: a.Content, Context: a.Context, SourceID: a.SourceID,
				Kind: memory.Kind(a.Kind), Durability: memory.Durability(a.Durability),
				Importance: a.Importance,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(r)
		}))
}

type memoryRecallArgs struct {
	Bank      string `json:"bank"`
	Query     string `json:"query"`
	Limit     int    `json:"limit,omitempty"`
	MaxTokens int    `json:"max_tokens,omitempty"`
}

func (t *ToolSet) memoryRecallTool() actool.CoreTool {
	return readTool("memory_recall",
		"Hindsight recall：四路并行检索（语义/关键词/实体图/时间）+ 加权 RRF 融合，返回带证据来源与命中策略的记忆。",
		obj(map[string]any{
			"bank": str("记忆银行 id，缺省 default"),
			"query": str("检索问题"),
			"limit": intp("返回条数（缺省 8）"),
			"max_tokens": intp("token 预算（缺省 2000）"),
		}, "query"),
		t.needMemory("memory_recall", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a memoryRecallArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Bank == "" {
				a.Bank = "default"
			}
			r, err := t.mem.Recall(ctx, memory.RecallRequest{
				Bank: a.Bank, Query: a.Query, Limit: a.Limit, MaxTokens: a.MaxTokens,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(r)
		}))
}

type memoryReflectArgs struct {
	Bank       string `json:"bank"`
	Query      string `json:"query"`
	UpsertPage string `json:"upsert_page,omitempty"`
	PageQuestion string `json:"page_question,omitempty"`
}

func (t *ToolSet) memoryReflectTool() actool.CoreTool {
	return readTool("memory_reflect",
		"Hindsight reflect：对已有证据做深度反思，检测矛盾、按 bank 倾向生成结论；可同步刷新 mental model 页面。",
		obj(map[string]any{
			"bank": str("记忆银行 id，缺省 default"),
			"query": str("需要深度分析的问题"),
			"upsert_page": str("要刷新/新建的 mental model 页面名（可选）"),
			"page_question": str("页面的常驻问题（可选）"),
		}, "query"),
		t.needMemory("memory_reflect", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a memoryReflectArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Bank == "" {
				a.Bank = "default"
			}
			r, err := t.mem.Reflect(ctx, memory.ReflectRequest{
				Bank: a.Bank, Query: a.Query, UpsertPage: a.UpsertPage, PageQuestion: a.PageQuestion,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(r)
		}))
}

type memoryFeedbackArgs struct {
	Bank   string   `json:"bank"`
	Query  string   `json:"query"`
	Useful []string `json:"useful_ids"`
}

func (t *ToolSet) memoryFeedbackTool() actool.CoreTool {
	return writeTool("memory_feedback",
		"ALMA 策略进化：标记某次 recall 中真正有用的记忆 id，按各策略 precision@K 乘法更新语义/关键词/图/时间权重。",
		obj(map[string]any{
			"bank": str("记忆银行 id，缺省 default"),
			"query": str("对应的检索问题"),
			"useful_ids": map[string]any{
				"type": "array", "items": map[string]any{"type": "string"},
				"description": "有用的记忆 id 列表",
			},
		}, "query", "useful_ids"),
		t.needMemory("memory_feedback", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a memoryFeedbackArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Bank == "" {
				a.Bank = "default"
			}
			w, err := t.mem.Feedback(a.Bank, a.Query, a.Useful)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(w)
		}))
}

type memoryLifecycleArgs struct {
	Bank      string  `json:"bank"`
	Query     string  `json:"query,omitempty"`
	ID        string  `json:"id,omitempty"`
	Threshold float64 `json:"threshold,omitempty"`
	DryRun    bool    `json:"dry_run,omitempty"`
}

func (t *ToolSet) memoryForgetTool() actool.CoreTool {
	return writeTool("memory_forget",
		"类人遗忘：按艾宾浩斯保持度衰减归档低价值旧记忆，可按语义 query 定向遗忘；归档留痕不物理删除。",
		obj(map[string]any{
			"bank": str("记忆银行 id，缺省 default"),
			"query": str("定向遗忘的语义主题（可选）"),
			"threshold": map[string]any{"type": "number", "description": "保持度低于该值即遗忘（可选）"},
			"dry_run": map[string]any{"type": "boolean", "description": "仅预览不写入"},
		}),
		t.needMemory("memory_forget", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a memoryLifecycleArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Bank == "" {
				a.Bank = "default"
			}
			r, err := t.mem.Forget(ctx, memory.ForgetOptions{
				Bank: a.Bank, Query: a.Query, Threshold: a.Threshold, DryRun: a.DryRun,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(r)
		}))
}

func (t *ToolSet) memoryCompressTool() actool.CoreTool {
	return writeTool("memory_compress",
		"类人压缩：把退潮但重要的原始记忆按主题折叠成带证据链的摘要（compression_level=1），原文归档留痕。",
		obj(map[string]any{
			"bank": str("记忆银行 id，缺省 default"),
			"dry_run": map[string]any{"type": "boolean", "description": "仅预览不写入"},
		}),
		t.needMemory("memory_compress", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a memoryLifecycleArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Bank == "" {
				a.Bank = "default"
			}
			r, err := t.mem.Compress(ctx, memory.CompressOptions{Bank: a.Bank, DryRun: a.DryRun})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(r)
		}))
}

func (t *ToolSet) memoryRememberTool() actool.CoreTool {
	return writeTool("memory_remember",
		"类人回忆强化：显式重温一条记忆，按艾宾浩斯模型提高记忆强度、减缓后续遗忘。",
		obj(map[string]any{
			"bank": str("记忆银行 id，缺省 default"),
			"id": str("要重温的记忆 id"),
		}, "id"),
		t.needMemory("memory_remember", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a memoryLifecycleArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Bank == "" {
				a.Bank = "default"
			}
			r, err := t.mem.Remember(a.Bank, a.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(r)
		}))
}
