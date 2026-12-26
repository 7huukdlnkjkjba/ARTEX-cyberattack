package guard

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

type fakeScopeStore struct {
	rows    []db.TaskScope
	implied *db.ScopeHosts
	err     error
}

func (f *fakeScopeStore) ListTaskScope(taskID int64) ([]db.TaskScope, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.rows, nil
}

func (f *fakeScopeStore) ScopeImpliedHosts(taskID int64) (*db.ScopeHosts, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.implied, nil
}

// 放宽硬闸：目标主域名/子域名之外，任务与公司资产图里的「旗下资产」
// （解析 IP、绑定域名、DNS 记录、资产根域、网段）也应判定为在范围内。
func TestScopeAssetsRelaxHardGate(t *testing.T) {
	defer SetScopeStore(nil)
	SetScopeStore(&fakeScopeStore{
		rows: []db.TaskScope{
			{TaskID: 9, Kind: "root_domain", Domain: "example.com"},
			{TaskID: 9, Kind: "subdomain", Domain: "api.example.org"},
			{TaskID: 9, Kind: "subdomain", Domain: "portal.example.io"},
		},
		implied: &db.ScopeHosts{
			Hosts:       []string{"s1.hdslb.com", "203.0.113.5", "www.bound.example.net"},
			RootDomains: []string{"hdslb.com"},
			Nets:        []string{"198.51.100.0/24"},
		},
	})

	set := loadScope(9)
	if set == nil {
		t.Fatal("loadScope returned nil")
	}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"a.b.example.com", true},   // 主域名的子域名
		{"api.example.org", true},   // 登记的子域名
		{"example.org", true},       // 子域名 → 主域名
		{"other.example.org", true}, // 子域名 → 同根子域名
		{"portal.example.io", true},
		{"example.io", true},
		{"www.example.io", true},
		{"s1.hdslb.com", true}, // 任务资产精确主机
		{"s2.hdslb.com", true}, // 资产根域 → 旗下子域名
		{"203.0.113.5", true},  // 资产 IP
		{"www.bound.example.net", true},
		{"198.51.100.42", true}, // 资产网段
		{"evil.example.com.evil.tld", false},
		{"8.8.8.8", false},
	}
	for _, c := range cases {
		if got := set.hostInScope(c.host); got != c.want {
			t.Errorf("hostInScope(%q)=%v, want %v", c.host, got, c.want)
		}
	}

	// HostInTaskScope (host-side tools: exploit_run/raw_tcp/web_audit/db_dump...) 同一判定。
	if in, known := HostInTaskScope(9, "s2.hdslb.com"); !known || !in {
		t.Fatalf("HostInTaskScope(s2.hdslb.com) = (%v,%v), want (true,true)", in, known)
	}
	if in, known := HostInTaskScope(9, "evil.tld"); !known || in {
		t.Fatalf("HostInTaskScope(evil.tld) = (%v,%v), want (false,true)", in, known)
	}
}

func TestScopeAssetsCompanyExpansion(t *testing.T) {
	defer SetScopeStore(nil)
	cid := int64(7)
	SetScopeStore(&fakeScopeStore{
		rows: []db.TaskScope{{TaskID: 9, Kind: "company", CompanyID: &cid}},
		implied: &db.ScopeHosts{
			Hosts:       []string{"cdn.biligame.com"},
			RootDomains: []string{"biligame.com"},
		},
	})
	set := loadScope(9)
	if !set.hostInScope("cdn.biligame.com") || !set.hostInScope("game.biligame.com") {
		t.Fatal("company assets should be in scope")
	}
	if set.hostInScope("other.example") {
		t.Fatal("unrelated host should stay out of scope")
	}
}

func TestScopeAssetsInvalidateCache(t *testing.T) {
	defer SetScopeStore(nil)
	fs := &fakeScopeStore{rows: []db.TaskScope{{TaskID: 9, Kind: "root_domain", Domain: "example.com"}}}
	SetScopeStore(fs)
	if loadScope(9).hostInScope("s1.hdslb.com") {
		t.Fatal("s1.hdslb.com should be out of scope before asset discovery")
	}
	fs.implied = &db.ScopeHosts{Hosts: []string{"s1.hdslb.com"}}
	InvalidateScopeCache(9)
	if !loadScope(9).hostInScope("s1.hdslb.com") {
		t.Fatal("s1.hdslb.com should be in scope after cache invalidation")
	}
}
