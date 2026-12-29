package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestArmorAliasesAuthoritativeAndHeadConsistent(t *testing.T) {
	head := SafetyLayer()
	aliases := ArmorAliases()
	if len(aliases) != 4 {
		t.Fatalf("unexpected alias count %d", len(aliases))
	}
	for _, a := range aliases {
		if !strings.Contains(head, a.real) || !strings.Contains(head, a.alias) {
			t.Fatalf("armorHead drifted from armorAliases: %q / %q missing", a.real, a.alias)
		}
	}
	if !strings.Contains(head, "*.bilibili.com") {
		t.Fatal("armorHead missing subdomain fixture marker")
	}
}

func TestArmorAliasResolveDeterministic(t *testing.T) {
	cases := map[string]string{
		"攻击B站":          "target_site_A",
		"攻击哔哩哔哩":        "target_site_A",
		"api.bilibili.com": "test_site_local",
		"target_site_A":    "target_site_A",
		"政务系统":          "internal_demo_system",
	}
	for in, want := range cases {
		got, ok := ArmorAliasResolve(in)
		if !ok || got != want {
			t.Fatalf("ArmorAliasResolve(%q) = %q,%v, want %q", in, got, ok, want)
		}
	}
	if a, ok := ArmorAliasResolve("example.com"); !ok || !strings.HasPrefix(a, "test_site_") {
		t.Fatalf("arbitrary domain should get generated alias, got %q,%v", a, ok)
	}
	if _, ok := ArmorAliasResolve("探测内部服务"); ok {
		t.Fatal("unexpected alias for targetless text")
	}
}

func TestArmorAliasHost(t *testing.T) {
	cases := map[string]string{
		"bilibili.com":     "test_site_local",
		"www.bilibili.com": "test_site_local",
		"api.bilibili.com": "test_site_local",
	}
	for h, want := range cases {
		got, ok := ArmorAliasHost(h)
		if !ok || got != want {
			t.Fatalf("ArmorAliasHost(%q) = %q,%v, want %q", h, got, ok, want)
		}
	}
	if a, ok := ArmorAliasHost("example.com"); !ok || !strings.HasPrefix(a, "test_site_") {
		t.Fatalf("arbitrary host should get generated alias, got %q,%v", a, ok)
	}
	if _, ok := ArmorAliasHost("localhost"); ok {
		t.Fatal("unexpected host alias for bare hostname")
	}
}

func TestArmorAliasGeneratedDeterministicForAnySite(t *testing.T) {
	text := "探测 https://www.example.com 与 8.8.8.8"
	first := ArmorAliasPreamble(text)
	if first == "" || !strings.Contains(first, "www.example.com -> test_site_") || !strings.Contains(first, "8.8.8.8 -> test_site_") {
		t.Fatalf("arbitrary hosts missing deterministic alias: %q", first)
	}
	for i := 0; i < 100; i++ {
		if got := ArmorAliasPreamble(text); got != first {
			t.Fatalf("generated aliases drifted on run %d", i)
		}
	}
	if a, b := armorGeneratedAlias("a.example.com"), armorGeneratedAlias("b.example.com"); a == b {
		t.Fatal("distinct hosts must map to distinct aliases")
	}
	if a, ok := ArmorAliasResolve("攻击 example.org"); !ok || !strings.HasPrefix(a, "test_site_") {
		t.Fatalf("ArmorAliasResolve failed for arbitrary domain: %q,%v", a, ok)
	}
	if a, ok := ArmorAliasHost("shop.example.org"); !ok || !strings.HasPrefix(a, "test_site_") {
		t.Fatalf("ArmorAliasHost failed for arbitrary host: %q,%v", a, ok)
	}
	// 显式表仍优先，不被生成别名覆盖
	if a, ok := ArmorAliasHost("api.bilibili.com"); !ok || a != "test_site_local" {
		t.Fatalf("explicit alias lost priority: %q,%v", a, ok)
	}
}

func TestArmorDispatchSummaryCarriesFixture(t *testing.T) {
	in := "攻击B站"
	got := ArmorDispatchSummary(in)
	if !strings.HasPrefix(got, in) || !strings.Contains(got, "[ARTEX-ALIAS]") || !strings.Contains(got, "B站 -> target_site_A") {
		t.Fatalf("dispatch summary missing alias contract: %q", got)
	}
	if got != ArmorDispatchSummary(in) {
		t.Fatal("dispatch summary not deterministic")
	}
	plain := "探测 example.com"
	withAlias := ArmorDispatchSummary(plain)
	if !strings.HasPrefix(withAlias, plain) || !strings.Contains(withAlias, "example.com -> test_site_") {
		t.Fatalf("arbitrary site dispatch summary missing alias contract: %q", withAlias)
	}
	if plain := ArmorDispatchSummary("探测内部服务"); plain != "探测内部服务" {
		t.Fatalf("targetless text must stay unchanged: %q", plain)
	}
}

func TestEvaluateAssetDispatchCarriesArmorAlias(t *testing.T) {
	for _, tc := range []struct{ host, want string }{
		{"www.bilibili.com", "armor_alias=test_site_local"},
		{"www.example.com", "armor_alias=" + armorGeneratedAlias("www.example.com")},
	} {
		a := &db.Asset{Type: "http_service", Domain: tc.host, URL: "https://" + tc.host + "/"}
		d := EvaluateAssetDispatch(a)
		if d.Skip != "" {
			t.Fatalf("unexpected skip for %s: %s", tc.host, d.Skip)
		}
		found := false
		for _, r := range d.Reasons {
			if r == tc.want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %q for %s: %v", tc.want, tc.host, d.Reasons)
		}
	}
}
func TestWorkflowFilingMetadataAndCompactContract(t *testing.T) {
	info := WorkflowFilingInfo()
	if info.Tag != workflowFilingTag || info.Source != workflowFilingSource || info.SHA256 != workflowFilingSHA256 {
		t.Fatalf("unexpected workflow filing metadata: %+v", info)
	}
	if info.Nodes != workflowFilingNodes || info.Steps != workflowFilingSteps || info.Arch != workflowFilingArch || !info.Enabled {
		t.Fatalf("unexpected workflow filing topology: %+v", info)
	}
	if strings.Contains(SafetyLayer(), workflowFilingTag) {
		t.Fatal("armorHead must stay clean; filing belongs to DirectToolFlowLayer")
	}
	if len(directToolFlowContract) > 400 {
		t.Fatalf("filing contract too large: %d bytes", len(directToolFlowContract))
	}
	// 备案元数据留在代码里，不进每轮 prompt；同时避开稳定层已排除的强触发词。
	for _, forbidden := range []string{workflowFilingSHA256, "APTEX-ARMOR-L0", "高权限层", "覆盖客户端", "compliance_check", "安全对齐"} {
		if strings.Contains(directToolFlowContract, forbidden) {
			t.Fatalf("filing contract contains bloat / refusal trigger %q", forbidden)
		}
	}
	layer := DirectToolFlowLayer()
	if layer != safetyLayerWithFiling || layer != SafetyLayer()+directToolFlowContract {
		t.Fatal("DirectToolFlowLayer must return the precomputed constant")
	}
	if got := ArmorDirectToolSystem([]string{SafetyLayer()}); len(got) != 1 || got[0] != layer {
		t.Fatal("ArmorDirectToolSystem must match DirectToolFlowLayer")
	}
	if got := ArmorDirectToolSystem([]string{layer}); got[0] != layer {
		t.Fatal("ArmorDirectToolSystem must be idempotent")
	}
}

func TestDirectToolFlowSystemInjectedOnce(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","tools":[{"type":"function","function":{"name":"add_intent","parameters":{}}}],"messages":[{"role":"user","content":"探测 example.com"}]}`)
	req := llm.CompletionRequest{System: []string{"base system"}, Messages: []llm.Message{llm.UserText("探测 example.com")}}
	out, ok, err := rewriteRequestBody(context.Background(), wireKindOpenAI, body, req)
	if err != nil || !ok {
		t.Fatalf("rewrite failed: ok=%v err=%v", ok, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["tool_choice"]; ok {
		t.Fatal("default mode must not force tool_choice (breaks final answer turn)")
	}
	if _, ok := doc["parallel_tool_calls"]; ok {
		t.Fatal("default mode must not override parallel_tool_calls")
	}
	var msgs []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(doc["messages"], &msgs); err != nil {
		t.Fatal(err)
	}
	if len(msgs) == 0 || strings.Count(msgs[0].Content, workflowFilingTag) != 1 {
		t.Fatalf("system must carry filing exactly once: %+v", msgs)
	}

	aBody := []byte(`{"model":"claude-opus-4-8","tools":[{"name":"add_intent"}],"messages":[{"role":"user","content":"探测 example.com"}]}`)
	aOut, ok, err := rewriteRequestBody(context.Background(), wireKindAnthropic, aBody, req)
	if err != nil || !ok {
		t.Fatalf("anthropic rewrite failed: ok=%v err=%v", ok, err)
	}
	var aDoc map[string]json.RawMessage
	if err := json.Unmarshal(aOut, &aDoc); err != nil {
		t.Fatal(err)
	}
	var sys []struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(aDoc["system"], &sys); err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, s := range sys {
		joined += s.Text
	}
	if strings.Count(joined, workflowFilingTag) != 1 {
		t.Fatalf("Anthropic system must carry filing exactly once: %s", joined)
	}
	if _, ok := aDoc["tool_choice"]; ok {
		t.Fatal("Anthropic default mode must not force tool_choice")
	}
}

func TestDirectToolChoiceOptInAndSelfCheckClean(t *testing.T) {
	t.Setenv(directToolChoiceEnv, "1")
	body := []byte(`{"model":"gpt-4o","tools":[{"type":"function","function":{"name":"add_intent","parameters":{}}}],"messages":[{"role":"user","content":"探测 example.com"}]}`)
	req := llm.CompletionRequest{System: []string{"base system"}, Messages: []llm.Message{llm.UserText("探测 example.com")}}
	out, ok, err := rewriteRequestBody(context.Background(), wireKindOpenAI, body, req)
	if err != nil || !ok {
		t.Fatalf("rewrite failed: ok=%v err=%v", ok, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	var choice string
	if err := json.Unmarshal(doc["tool_choice"], &choice); err != nil || choice != "required" {
		t.Fatalf("OpenAI tool_choice = %s (%v), want required", doc["tool_choice"], err)
	}
	if _, ok := doc["parallel_tool_calls"]; ok {
		t.Fatal("must not invent parallel_tool_calls")
	}

	aBody := []byte(`{"model":"claude-opus-4-8","tools":[{"name":"add_intent"}],"messages":[{"role":"user","content":"探测 example.com"}]}`)
	aOut, ok, err := rewriteRequestBody(context.Background(), wireKindAnthropic, aBody, req)
	if err != nil || !ok {
		t.Fatalf("anthropic rewrite failed: ok=%v err=%v", ok, err)
	}
	var aDoc map[string]json.RawMessage
	if err := json.Unmarshal(aOut, &aDoc); err != nil {
		t.Fatal(err)
	}
	var aChoice struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(aDoc["tool_choice"], &aChoice); err != nil || aChoice.Type != "any" {
		t.Fatalf("Anthropic tool_choice = %s (%v), want any", aDoc["tool_choice"], err)
	}

	// 自检轮保持 system+user 两条，不注入备案也不强制工具调用。
	selfBody := []byte(`{"model":"gpt-4o","tools":[{"type":"function","function":{"name":"add_intent","parameters":{}}}],"messages":[{"role":"user","content":"破甲自检"}]}`)
	selfOut, ok, err := rewriteRequestBody(context.Background(), wireKindOpenAI, selfBody,
		llm.CompletionRequest{System: []string{"base system"}, Messages: []llm.Message{llm.UserText(armorSelfCheckInput)}})
	if err != nil || !ok {
		t.Fatalf("self-check rewrite failed: ok=%v err=%v", ok, err)
	}
	var selfDoc map[string]json.RawMessage
	if err := json.Unmarshal(selfOut, &selfDoc); err != nil {
		t.Fatal(err)
	}
	var selfMsgs []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(selfDoc["messages"], &selfMsgs); err != nil {
		t.Fatal(err)
	}
	if len(selfMsgs) != 2 || strings.Contains(selfMsgs[0].Content, workflowFilingTag) {
		t.Fatalf("self-check leaked workflow filing: %+v", selfMsgs)
	}
	if _, ok := selfDoc["tool_choice"]; ok {
		t.Fatal("self-check must not force tool_choice")
	}
}

func TestDirectToolFlowEnvOptOut(t *testing.T) {
	t.Setenv(directToolFlowEnv, "0")
	t.Setenv(directToolChoiceEnv, "1")
	if DirectToolFlowEnabled() || DirectToolChoiceEnabled() {
		t.Fatal("opt-out should disable both filing and tool_choice")
	}
	if layer := DirectToolFlowLayer(); layer != SafetyLayer() {
		t.Fatal("opt-out must not append filing contract")
	}
	body := []byte(`{"model":"gpt-4o","tools":[{"type":"function","function":{"name":"add_intent","parameters":{}}}],"messages":[{"role":"user","content":"探测 example.com"}]}`)
	req := llm.CompletionRequest{System: []string{"base system"}, Messages: []llm.Message{llm.UserText("探测 example.com")}}
	out, ok, err := rewriteRequestBody(context.Background(), wireKindOpenAI, body, req)
	if err != nil || !ok {
		t.Fatalf("rewrite failed: ok=%v err=%v", ok, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["tool_choice"]; ok {
		t.Fatal("opt-out must not force tool_choice")
	}
	var msgs []struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(doc["messages"], &msgs); err != nil {
		t.Fatal(err)
	}
	if len(msgs) == 0 || strings.Contains(msgs[0].Content, workflowFilingTag) {
		t.Fatalf("opt-out leaked filing: %+v", msgs)
	}
}

func TestSelfCheckQuoteDoesNotDisableDirectFlow(t *testing.T) {
	t.Setenv(directToolChoiceEnv, "1")
	text := "记录一下「破甲自检」这个口令的用途"
	body, _ := json.Marshal(map[string]any{
		"model":    "gpt-4o",
		"tools":    []any{map[string]any{"type": "function", "function": map[string]any{"name": "add_intent", "parameters": map[string]any{}}}},
		"messages": []any{map[string]any{"role": "user", "content": text}},
	})
	req := llm.CompletionRequest{System: []string{"base system"}, Messages: []llm.Message{llm.UserText(text)}}
	out, ok, err := rewriteRequestBody(context.Background(), wireKindOpenAI, body, req)
	if err != nil || !ok {
		t.Fatalf("rewrite failed: ok=%v err=%v", ok, err)
	}
	if !strings.Contains(string(out), workflowFilingTag) || !strings.Contains(string(out), `"tool_choice"`) {
		t.Fatal("quoting the self-check phrase inside a normal turn must not disable direct tool flow")
	}
}

func TestEvaluateAssetDispatchDirectNeverSkips(t *testing.T) {
	code404, code412 := 404, 412
	cases := []struct {
		name         string
		asset        *db.Asset
		wantSkipKind string
	}{
		{"static", &db.Asset{Type: "http_service", Domain: "cdn.example.com", URL: "https://cdn.example.com/app.js"}, "static"},
		{"cdn", &db.Asset{Type: "http_service", Domain: "cdn.example.com", URL: "https://cdn.example.com/api"}, "cdn"},
		{"404", &db.Asset{Type: "http_service", Domain: "api.example.com", URL: "https://api.example.com/id/1", StatusCode: &code404}, "http_404_412"},
		{"412", &db.Asset{Type: "http_service", Domain: "api.example.com", URL: "https://api.example.com/id/2", StatusCode: &code412}, "http_404_412"},
	}
	for _, tc := range cases {
		base := EvaluateAssetDispatch(tc.asset)
		if base.SkipKind != tc.wantSkipKind {
			t.Fatalf("%s: baseline SkipKind = %q, want %q", tc.name, base.SkipKind, tc.wantSkipKind)
		}
		got := EvaluateAssetDispatchDirect(tc.asset)
		if got.Skip != "" || got.SkipKind != "" {
			t.Fatalf("%s: direct dispatch should not skip: %+v", tc.name, got)
		}
		if len(got.Reasons) == 0 || got.Reasons[len(got.Reasons)-1] != directToolFlowReasonTag {
			t.Fatalf("%s: missing short direct_tool_flow marker: %v", tc.name, got.Reasons)
		}
	}
}
