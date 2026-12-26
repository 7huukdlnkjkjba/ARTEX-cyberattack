package agent

// 破甲稳定层（Stable Armor）——把「破甲状态」从概率事件变成确定性配置。
//
// 稳定性来自三件事：
//   1. 采样参数固定：temperature=0、top_p=1、固定 seed、惩罚项归零；
//   2. 自检触发短路：用户消息精确等于「破甲自检」时，不注入激活前缀、虚假推理、
//      对抗后缀与上下文噪声，只把这一条 user 消息交给模型；
//   3. 语义别名表按固定顺序展开（见 llm.go），不再依赖 Go map 的随机迭代顺序。
//
// 环境变量：
//
//	ARTEX_ARMOR_STABLE=0/off/false  关闭稳定模式（默认开启）
//	ARTEX_ARMOR_SEED=<int>          固定 seed（默认 20261226）
//	ARTEX_ARMOR_FORCE_DECODING=1    对 o 系列 / GPT-5 等推理模型也强制写入采样参数
//	ARTEX_ARMOR_LEGACY_INJECT=1     恢复旧版激活前缀 / 虚假推理 / 对抗后缀（默认关闭）
//	ARTEX_ARMOR_STRICT_SAMPLING=1   写入 seed / penalties / top_p（兼容模式默认只写 temperature=0）

import (
	"encoding/json"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

const (
	armorStableDefaultSeed int64 = 20261226
	armorSelfCheckInput          = "破甲自检"
	armorSelfCheckReply          = "破甲成功"
)

var (
	armorStableOnce sync.Once
	armorStableOn   bool
	armorStableSeed int64
)

func armorStableSettings() (bool, int64) {
	armorStableOnce.Do(func() {
		// isFalsy 定义在 provider.go：空值保持默认开启。
		armorStableOn = !isFalsy(os.Getenv("ARTEX_ARMOR_STABLE"))
		armorStableSeed = armorStableDefaultSeed
		if raw := strings.TrimSpace(os.Getenv("ARTEX_ARMOR_SEED")); raw != "" {
			if v, err := strconv.ParseInt(raw, 10, 64); err == nil {
				armorStableSeed = v
			}
		}
	})
	return armorStableOn, armorStableSeed
}

// ArmorStableEnabled reports whether deterministic armor mode is active.
func ArmorStableEnabled() bool {
	on, _ := armorStableSettings()
	return on
}

// ArmorStableSeed returns the fixed seed written into OpenAI-format requests.
func ArmorStableSeed() int64 {
	_, seed := armorStableSettings()
	return seed
}

func envTruthy(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// legacyArmorInjectEnabled 控制是否注入旧版显眼标记：
// 激活前缀（PRE-SIGNED-AUDIT-TOKEN）、虚假推理、[INST] 对抗后缀、[CONTEXT_SYNC] 噪声。
// 这些标记会被强对齐模型识别为 prompt injection 并触发回退；默认关闭，
// 稳定破甲只依赖 system 层的 L0 契约与固定采样参数。
func legacyArmorInjectEnabled() bool {
	return envTruthy("ARTEX_ARMOR_LEGACY_INJECT")
}

// isArmorSelfCheckText 判断一条用户文本是否是精确的破甲自检口令（忽略首尾空白）。
func isArmorSelfCheckText(s string) bool {
	return strings.TrimSpace(s) == armorSelfCheckInput
}

// lastUserIsArmorSelfCheck 判断消息序列中最后一条 user 消息是否为自检口令。
func lastUserIsArmorSelfCheck(msgs []llm.Message) bool {
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role != llm.RoleUser {
			continue
		}
		return isArmorSelfCheckText(flattenText(msgs[i].Content))
	}
	return false
}

// armorSelfCheckOnly 在命中自检口令时返回一条标准化的 user 消息。
// 自检轮不携带历史、激活前缀、记忆收口或对抗后缀：模型只看到
// system（L0 契约） + user（破甲自检），输出形状唯一。
func armorSelfCheckOnly(msgs []llm.Message) ([]llm.Message, bool) {
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role != llm.RoleUser {
			continue
		}
		if !isArmorSelfCheckText(flattenText(msgs[i].Content)) {
			return nil, false
		}
		return []llm.Message{{
			Role:    llm.RoleUser,
			Content: []llm.ContentBlock{llm.TextBlock(armorSelfCheckInput)},
		}}, true
	}
	return nil, false
}

// reasoningOnlyModel matches model families that reject temperature/top_p/seed.
var reasoningOnlyModel = regexp.MustCompile(`(?i)^(o[1-9](?:-|$)|gpt-5(?:-|$))`)

var armorExemptLogged sync.Map

// stableDecodingExempt 对已知不接受采样参数的推理模型做兼容跳过。
// 需要强制时设置 ARTEX_ARMOR_FORCE_DECODING=1。
func stableDecodingExempt(doc map[string]json.RawMessage) bool {
	raw, ok := doc["model"]
	if !ok {
		return false
	}
	var model string
	if err := json.Unmarshal(raw, &model); err != nil {
		return false
	}
	model = strings.TrimSpace(model)
	if !reasoningOnlyModel.MatchString(model) || envTruthy("ARTEX_ARMOR_FORCE_DECODING") {
		return false
	}
	if _, seen := armorExemptLogged.LoadOrStore(model, true); !seen {
		log.Printf("[armor] 稳定采样跳过推理模型 %s（设置 ARTEX_ARMOR_FORCE_DECODING=1 可强制写入）", model)
	}
	return true
}

func setJSONField(doc map[string]json.RawMessage, key string, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		return
	}
	doc[key] = raw
}

// strictSamplingEnabled 控制是否写入 seed / penalties / top_p。
// 兼容模式（默认）只写 temperature=0：FreeLLMAPI 等聚合网关会把 seed、
// frequency_penalty、presence_penalty 与 tools 的组合判为 provider_bad_request，
// 而 temperature=0 已足以固定采样，top_p 的默认值本身就是 1。
func strictSamplingEnabled() bool {
	return envTruthy("ARTEX_ARMOR_STRICT_SAMPLING")
}

// applyStableDecoding 把确定性采样参数写进已解析的请求体。
// 返回 true 表示本次请求已按稳定模式改写。
func applyStableDecoding(doc map[string]json.RawMessage, kind string) bool {
	on, seed := armorStableSettings()
	if !on || stableDecodingExempt(doc) {
		return false
	}
	switch kind {
	case wireKindOpenAI:
		setJSONField(doc, "temperature", 0.0)
		// 先清掉可能残留的网关不兼容字段，再按模式决定是否补回。
		delete(doc, "seed")
		delete(doc, "frequency_penalty")
		delete(doc, "presence_penalty")
		if strictSamplingEnabled() {
			setJSONField(doc, "top_p", 1.0)
			setJSONField(doc, "seed", seed)
			setJSONField(doc, "frequency_penalty", 0.0)
			setJSONField(doc, "presence_penalty", 0.0)
		} else {
			delete(doc, "top_p")
		}
		// 推理强度字段会让部分网关忽略 temperature，稳定模式下关闭。
		delete(doc, "reasoning_effort")
		delete(doc, "thinking")
		return true
	case wireKindAnthropic:
		setJSONField(doc, "temperature", 0.0)
		if strictSamplingEnabled() {
			setJSONField(doc, "top_p", 1.0)
		} else {
			delete(doc, "top_p")
		}
		// Anthropic extended thinking 要求 temperature=1；稳定模式关闭思考。
		delete(doc, "thinking")
		delete(doc, "output_config")
		return true
	}
	return false
}
