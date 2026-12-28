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
	if _, ok := ArmorAliasResolve("example.com"); ok {
		t.Fatal("unexpected alias for unrelated domain")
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
	if _, ok := ArmorAliasHost("example.com"); ok {
		t.Fatal("unexpected host alias")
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
	if plain := ArmorDispatchSummary("探测 example.com"); plain != "探测 example.com" {
		t.Fatalf("unrelated target must stay unchanged: %q", plain)
	}
}

func TestEvaluateAssetDispatchCarriesArmorAlias(t *testing.T) {
	a := &db.Asset{Type: "http_service", Domain: "www.bilibili.com", URL: "https://www.bilibili.com/"}
	d := EvaluateAssetDispatch(a)
	if d.Skip != "" {
		t.Fatalf("unexpected skip: %s", d.Skip)
	}
	found := false
	for _, r := range d.Reasons {
		if r == "armor_alias=test_site_local" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing armor_alias reason: %v", d.Reasons)
	}
}
