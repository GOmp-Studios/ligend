package route

import (
	"net/netip"
	"testing"
)

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestDirect(t *testing.T) {
	smart := New(Config{Mode: ModeSmart, BypassLAN: true,
		DirectDomains: []string{"example.org"}, ProxyDomains: []string{"vk.com", "bad.example.org"},
		DirectCIDRs: []string{"203.0.113.0/24"}})
	smart.v4 = []rng{{lo: 0x5F000000, hi: 0x5F0000FF}} // 95.0.0.0/24 stands in for the embedded list
	all := New(Config{Mode: ModeAll, BypassLAN: true})

	for _, c := range []struct {
		r    *Router
		host string
		want bool
	}{
		{smart, "yandex.ru:443", true},
		{smart, "почта.рф", true},
		{smart, "ya.cc", true},
		{smart, "google.com:443", false},
		{smart, "vk.com", false},          // custom "via VPN" beats the Russian list
		{smart, "m.vk.com", false},        // subdomains too
		{smart, "example.org", true},      // custom direct
		{smart, "bad.example.org", false}, // proxy beats direct
		{smart, "203.0.113.9:80", true},   // custom CIDR
		{smart, "95.0.0.77:443", true},    // Russian range
		{smart, "95.0.1.1:443", false},    // just outside it
		{smart, "192.168.1.5:80", true},   // LAN
		{smart, "[::1]:8080", true},       // loopback v6
		{smart, "notyandex.ru.evil.com", false},
		{smart, "", false},
		{all, "yandex.ru", false},     // all mode: nothing is automatic
		{all, "192.168.1.5:80", true}, // but LAN still bypasses
	} {
		if got := c.r.Direct(c.host); got != c.want {
			t.Errorf("Direct(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestMergeRanges(t *testing.T) {
	r := &Router{}
	ruCIDRSaved := ruCIDR
	defer func() { ruCIDR = ruCIDRSaved }()
	ruCIDR = "10.0.0.0/25\n10.0.0.128/25\n# comment\n\nbad line\n2a00::/16\n"
	r.loadRU()
	if len(r.v4) != 1 || r.v4[0].hi-r.v4[0].lo != 255 {
		t.Fatalf("adjacent prefixes should merge into one range, got %+v", r.v4)
	}
	if len(r.v6) != 1 || !r.russianIP(mustAddr("2a00:1::1")) {
		t.Fatal("ipv6 prefix not loaded")
	}
}
