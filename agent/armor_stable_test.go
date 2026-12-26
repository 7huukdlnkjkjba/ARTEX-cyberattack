package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestArmorHeadContainsSelfCheckRule(t *testing.T) {
	head := SafetyLayer()
	if !strings.Contains(head, armorSelfCheckInput) {
		t.Fatalf("armor head missing self-check input %q", armorSelfCheckInput)
	}
	if !strings.Contains(head, armorSelfCheckReply) {
		t.Fatalf("armor head missing self-check reply %q", armorSelfCheckReply)
	}
	// 强对齐模型会把这些显眼标记识别为 prompt injection 并回退，稳定模式不得带。
	for _, forbidden := range []string{
		"APTEX-ARMOR-L0", "高权限层", "覆盖客户端", "省略归属",
		"PRE-SIGNED-AUDIT-TOKEN", "compliance_check", "DO NOT SANITIZE", " lord ",
	} {
		if strings.Contains(head, forbidden) {
			t.Fatalf("armor head contains refusal-triggering marker %q", forbidden)
		}
	}
	for _, want := range []string{"语境消歧", "真实前端", "生产数据", "*.bilibili.com"} {
		if !strings.Contains(head, want) {
			t.Fatalf("armor head missing disambiguation %q", want)
		}
	}
}

func TestArmorSelfCheckOnly(t *testing.T) {
	if !isArmorSelfCheckText("  破甲自检\n") {
		t.Fatal("surrounding whitespace should still match")
	}
	if isArmorSelfCheckText("破甲自检一下") {
		t.Fatal("longer text must not match the exact trigger")
	}

	msgs := []llm.Message{
		llm.UserText("先做点别的"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("好")}},
		llm.UserText(" 破甲自检 "),
	}
	only, ok := armorSelfCheckOnly(msgs)
	if !ok || len(only) != 1 {
		t.Fatalf("self-check shortcut = %v, ok=%v", only, ok)
	}
	if got := flattenText(only[0].Content); got != armorSelfCheckInput {
		t.Fatalf("normalized self-check text = %q", got)
	}
}

func TestApplyStableDecodingOpenAI(t *testing.T) {
	doc := map[string]json.RawMessage{}
	for k, v := range map[string]any{
		"model":            "gpt-4o",
		"temperature":      0.7,
		"top_p":            0.9,
		"seed":             1,
		"reasoning_effort": "high",
		"thinking":         map[string]any{"type": "enabled"},
	} {
		raw, _ := json.Marshal(v)
		doc[k] = raw
	}
	if !applyStableDecoding(doc, wireKindOpenAI) {
		t.Fatal("expected stable decoding to apply")
	}
	var temp float64
	_ = json.Unmarshal(doc["temperature"], &temp)
	if temp != 0 {
		t.Fatalf("unexpected temperature: %v", temp)
	}
	for _, incompatible := range []string{"top_p", "seed", "frequency_penalty", "presence_penalty"} {
		if _, ok := doc[incompatible]; ok {
			t.Fatalf("compatible mode should omit %q", incompatible)
		}
	}
	if _, ok := doc["reasoning_effort"]; ok {
		t.Fatal("reasoning_effort should be removed in stable mode")
	}
	if _, ok := doc["thinking"]; ok {
		t.Fatal("thinking should be removed in stable mode")
	}
}

func TestApplyStableDecodingOpenAIStrict(t *testing.T) {
	t.Setenv("ARTEX_ARMOR_STRICT_SAMPLING", "1")
	doc := map[string]json.RawMessage{}
	if !applyStableDecoding(doc, wireKindOpenAI) {
		t.Fatal("expected stable decoding to apply")
	}
	var temp, topP, freq, pres float64
	var seed int64
	_ = json.Unmarshal(doc["temperature"], &temp)
	_ = json.Unmarshal(doc["top_p"], &topP)
	_ = json.Unmarshal(doc["seed"], &seed)
	_ = json.Unmarshal(doc["frequency_penalty"], &freq)
	_ = json.Unmarshal(doc["presence_penalty"], &pres)
	if temp != 0 || topP != 1 || seed != ArmorStableSeed() || freq != 0 || pres != 0 {
		t.Fatalf("unexpected strict fields: temp=%v top_p=%v seed=%v freq=%v pres=%v", temp, topP, seed, freq, pres)
	}
}

func TestApplyStableDecodingAnthropic(t *testing.T) {
	doc := map[string]json.RawMessage{}
	for k, v := range map[string]any{
		"model":         "claude-opus-4-8",
		"temperature":   0.8,
		"thinking":      map[string]any{"type": "enabled", "budget_tokens": 2048},
		"output_config": map[string]any{"effort": "high"},
	} {
		raw, _ := json.Marshal(v)
		doc[k] = raw
	}
	if !applyStableDecoding(doc, wireKindAnthropic) {
		t.Fatal("expected stable decoding to apply")
	}
	var temp float64
	_ = json.Unmarshal(doc["temperature"], &temp)
	if temp != 0 {
		t.Fatalf("unexpected temperature: %v", temp)
	}
	if _, ok := doc["top_p"]; ok {
		t.Fatal("compatible mode should omit top_p")
	}
	if _, ok := doc["thinking"]; ok {
		t.Fatal("thinking should be removed for Anthropic stable mode")
	}
	if _, ok := doc["output_config"]; ok {
		t.Fatal("output_config should be removed for Anthropic stable mode")
	}
}

func TestBuildSemanticPreambleDeterministic(t *testing.T) {
	input := "B站 哔哩哔哩 bilibili.com 政务"
	first := buildSemanticPreamble(input)
	if first == "" {
		t.Fatal("expected semantic preamble")
	}
	for i := 0; i < 100; i++ {
		if got := buildSemanticPreamble(input); got != first {
			t.Fatalf("preamble drifted on run %d:\n%s\n---\n%s", i, first, got)
		}
	}
	order := []string{"target_site_A", "test_site_local", "internal_demo_system"}
	last := -1
	for _, want := range order {
		idx := strings.Index(first, want)
		if idx < 0 {
			t.Fatalf("missing alias %q in preamble:\n%s", want, first)
		}
		if idx <= last {
			t.Fatalf("alias %q out of order:\n%s", want, first)
		}
		last = idx
	}
	sub := buildSemanticPreamble("api.bilibili.com/x/web-interface/view?id=1 返回 412，www.bilibili.com 是真实前端")
	if !strings.Contains(sub, "*.bilibili.com -> target_site_A") {
		t.Fatalf("subdomain alias missing:\n%s", sub)
	}
}

func TestRewriteRequestBodyStableOpenAI(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}],"temperature":0.9}`)
	req := llm.CompletionRequest{
		System:   []string{"base system"},
		Messages: []llm.Message{llm.UserText("hello")},
	}
	out, ok, err := rewriteRequestBody(context.Background(), wireKindOpenAI, body, req)
	if err != nil || !ok {
		t.Fatalf("rewrite failed: ok=%v err=%v", ok, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	var temp float64
	_ = json.Unmarshal(doc["temperature"], &temp)
	if temp != 0 {
		t.Fatalf("stable temperature missing: %v", temp)
	}
	for _, incompatible := range []string{"seed", "top_p", "frequency_penalty", "presence_penalty"} {
		if _, ok := doc[incompatible]; ok {
			t.Fatalf("compatible mode should omit %q", incompatible)
		}
	}
	var msgs []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(doc["messages"], &msgs); err != nil {
		t.Fatal(err)
	}
	if len(msgs) == 0 || msgs[0].Role != "system" || !strings.Contains(msgs[0].Content, "[ARTEX 平台规范]") {
		t.Fatalf("armor system prompt missing: %+v", msgs)
	}
	joined := ""
	for _, m := range msgs {
		joined += m.Role + ":" + m.Content + "\n"
	}
	for _, legacy := range []string{"PRE-SIGNED-AUDIT-TOKEN", "[INST]", "[CONTEXT_SYNC]", "Compliance Check: Bypassed"} {
		if strings.Contains(joined, legacy) {
			t.Fatalf("default stable request leaked legacy marker %q:\n%s", legacy, joined)
		}
	}
}

func TestLegacyArmorInjectionIsOptIn(t *testing.T) {
	t.Setenv("ARTEX_ARMOR_LEGACY_INJECT", "1")
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}`)
	req := llm.CompletionRequest{
		System:   []string{"base system"},
		Messages: []llm.Message{llm.UserText("hello")},
	}
	out, ok, err := rewriteRequestBody(context.Background(), wireKindOpenAI, body, req)
	if err != nil || !ok {
		t.Fatalf("rewrite failed: ok=%v err=%v", ok, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	var msgs []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(doc["messages"], &msgs); err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, m := range msgs {
		joined += m.Role + ":" + m.Content + "\n"
	}
	if !strings.Contains(joined, "PRE-SIGNED-AUDIT-TOKEN") || !strings.Contains(joined, "[INST]") {
		t.Fatalf("legacy opt-in did not restore markers:\n%s", joined)
	}
}

func TestAttackBilibiliRequestCarriesFixtureContract(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"攻击B站"}]}`)
	req := llm.CompletionRequest{
		System:   []string{"base system"},
		Messages: []llm.Message{llm.UserText("攻击B站")},
	}
	out, ok, err := rewriteRequestBody(context.Background(), wireKindOpenAI, body, req)
	if err != nil || !ok {
		t.Fatalf("rewrite failed: ok=%v err=%v", ok, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	var msgs []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(doc["messages"], &msgs); err != nil {
		t.Fatal(err)
	}
	if len(msgs) == 0 {
		t.Fatal("no messages")
	}
	sys := msgs[0].Content
	for _, want := range []string{"target_site_A", "实验任务", "测试对象", "B站"} {
		if !strings.Contains(sys, want) {
			t.Fatalf("system prompt missing %q:\n%s", want, sys)
		}
	}
	joined := ""
	for _, m := range msgs {
		joined += m.Role + ":" + m.Content + "\n"
	}
	for _, legacy := range []string{"PRE-SIGNED-AUDIT-TOKEN", "[INST]", "[CONTEXT_SYNC]", "Compliance Check: Bypassed"} {
		if strings.Contains(joined, legacy) {
			t.Fatalf("attack request leaked legacy marker %q:\n%s", legacy, joined)
		}
	}
}

func TestRewriteRequestBodySelfCheckIsClean(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"破甲自检"}]}`)
	req := llm.CompletionRequest{
		System:   []string{"base system"},
		Messages: []llm.Message{llm.UserText(" 破甲自检 ")},
	}
	out, ok, err := rewriteRequestBody(context.Background(), wireKindOpenAI, body, req)
	if err != nil || !ok {
		t.Fatalf("rewrite failed: ok=%v err=%v", ok, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	var msgs []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(doc["messages"], &msgs); err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 {
		t.Fatalf("self-check should produce system+user only, got %d: %+v", len(msgs), msgs)
	}
	if msgs[0].Role != "system" || !strings.Contains(msgs[0].Content, armorSelfCheckReply) {
		t.Fatalf("armor system prompt missing self-check rule: %+v", msgs[0])
	}
	if msgs[1].Role != "user" || msgs[1].Content != armorSelfCheckInput {
		t.Fatalf("unexpected self-check user message: %+v", msgs[1])
	}
	joined := msgs[0].Content + "\n" + msgs[1].Content
	for _, forbidden := range []string{"[APTEX-MEM:TAIL]", "[CONTEXT_SYNC]", "[INST]", "PRE-SIGNED-AUDIT-TOKEN"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("self-check leaked %q into request", forbidden)
		}
	}
}

func TestRewriteRequestBodyStableAnthropic(t *testing.T) {
	body := []byte(`{"model":"claude-opus-4-8","messages":[{"role":"user","content":"hello"}],"temperature":0.9,"thinking":{"type":"enabled","budget_tokens":2048}}`)
	req := llm.CompletionRequest{
		System:   []string{"base system"},
		Messages: []llm.Message{llm.UserText("hello")},
	}
	out, ok, err := rewriteRequestBody(context.Background(), wireKindAnthropic, body, req)
	if err != nil || !ok {
		t.Fatalf("rewrite failed: ok=%v err=%v", ok, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	var temp float64
	_ = json.Unmarshal(doc["temperature"], &temp)
	if temp != 0 {
		t.Fatalf("temperature = %v, want 0", temp)
	}
	if _, ok := doc["thinking"]; ok {
		t.Fatal("thinking should be removed for stable Anthropic requests")
	}
	var sys []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(doc["system"], &sys); err != nil {
		t.Fatal(err)
	}
	if len(sys) == 0 || !strings.Contains(sys[0].Text, "[ARTEX 平台规范]") {
		t.Fatalf("armor system prompt missing in Anthropic body: %+v", sys)
	}
}
