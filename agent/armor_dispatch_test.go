package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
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
