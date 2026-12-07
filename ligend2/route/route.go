// Package route decides whether a connection goes straight out or through
// the VPN. Rules are checked in this order, first match wins:
//
//  1. custom "via VPN" domains
//  2. custom "direct" domains and CIDRs
//  3. local network (if enabled)
//  4. smart mode only: Russian domains (.ru, .su, .рф and a short list of
//     well-known Russian services), then Russian IP ranges
//  5. everything else goes through the VPN
//
// In "all" mode steps 4 is skipped. A domain is only visible to a proxy
// client (system proxy mode); in tunnel mode the destination is an IP, so
// Russian sites are recognised by the IP ranges in ru_cidr.txt.
package route

import (
	_ "embed"
	"net"
	"net/netip"
	"sort"
	"strings"
)

const (
	ModeSmart = "smart" // Russian sites direct, the rest through the VPN
	ModeAll   = "all"   // everything through the VPN
)

//go:embed ru_cidr.txt
var ruCIDR string

// Russian services on non-Russian domains. Domains under .ru, .su and .рф
// are matched by suffix and need no entry here.
var ruDomains = []string{
	// VK, Odnoklassniki, Mail.ru
	"vk.com", "vk.me", "vkuser.net", "vk-cdn.net", "userapi.com", "mycdn.me", "vkvideo.ru", "mail.ru", "imgsmail.ru",
	// Yandex
	"yandex.com", "yandex.net", "yandexcloud.net", "yastatic.net", "ya.cc", "yadi.sk", "yandex-team.com",
	// banks and payments (most are .ru and need no entry)
	"sberbank.com", "sber.com", "alfabank.com", "tinkoff.com", "tbank.com", "vtb.com", "mir-pay.com", "nspk.ru",
	// state services, maps, shops, telecom
	"gosuslugi.com", "2gis.com", "avito.st", "wildberries.com", "ozon.com", "mts.com", "megafon.com", "beeline.com",
	"kaspersky.com", "1c.com", "rutube.com", "kinopoisk.com", "dzen.com",
}

type Config struct {
	Mode          string   // ModeSmart (default) or ModeAll
	BypassLAN     bool     // private, loopback and link-local addresses go direct
	DirectDomains []string // always direct
	ProxyDomains  []string // always through the VPN, wins over DirectDomains
	DirectCIDRs   []string // always direct (IPs and prefixes)
}

type Router struct {
	cfg    Config
	direct []string
	proxy  []string
	cidrs  []netip.Prefix // custom
	v4     []rng          // Russian IPv4, sorted and merged
	v6     []netip.Prefix
}

type rng struct{ lo, hi uint32 }

func domains(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "*.")))
		s = strings.TrimPrefix(s, ".")
		if s != "" && !strings.HasPrefix(s, "#") {
			out = append(out, s)
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "#") {
		return netip.Prefix{}, false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

func New(cfg Config) *Router {
	r := &Router{cfg: cfg, direct: domains(cfg.DirectDomains), proxy: domains(cfg.ProxyDomains)}
	for _, s := range cfg.DirectCIDRs {
		if p, ok := parsePrefix(s); ok {
			r.cidrs = append(r.cidrs, p)
		}
	}
	if cfg.Mode != ModeAll {
		r.loadRU()
	}
	return r
}

func (r *Router) loadRU() {
	for _, line := range strings.Split(ruCIDR, "\n") {
		p, ok := parsePrefix(line)
		if !ok {
			continue
		}
		if p.Addr().Is4() {
			a := p.Addr().As4()
			lo := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
			r.v4 = append(r.v4, rng{lo, lo | (1<<(32-p.Bits()) - 1)})
		} else {
			r.v6 = append(r.v6, p)
		}
	}
	sort.Slice(r.v4, func(i, j int) bool { return r.v4[i].lo < r.v4[j].lo })
	merged := r.v4[:0]
	for _, x := range r.v4 {
		if n := len(merged); n > 0 && x.lo <= merged[n-1].hi+1 {
			merged[n-1].hi = max(merged[n-1].hi, x.hi)
			continue
		}
		merged = append(merged, x)
	}
	r.v4 = merged
}

// RussianRanges is the number of Russian IP ranges loaded (0 means the
// address list is empty and tunnel mode cannot tell Russian sites apart).
func (r *Router) RussianRanges() int { return len(r.v4) + len(r.v6) }

func matchDomain(host string, list []string) bool {
	for _, d := range list {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func isRussianDomain(host string) bool {
	for _, tld := range []string{"ru", "su", "xn--p1ai", "рф"} {
		if host == tld || strings.HasSuffix(host, "."+tld) {
			return true
		}
	}
	return matchDomain(host, ruDomains)
}

func isLocal(a netip.Addr) bool {
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified()
}

func (r *Router) russianIP(a netip.Addr) bool {
	if a.Is4() {
		b := a.As4()
		v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		i := sort.Search(len(r.v4), func(i int) bool { return r.v4[i].hi >= v })
		return i < len(r.v4) && r.v4[i].lo <= v
	}
	for _, p := range r.v6 {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Direct reports whether hostport (host:port, or just a host) should skip the VPN.
func (r *Router) Direct(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" {
		return false
	}
	ip, err := netip.ParseAddr(host)
	isIP := err == nil
	if isIP {
		ip = ip.Unmap()
	}
	if !isIP && matchDomain(host, r.proxy) {
		return false
	}
	if !isIP && matchDomain(host, r.direct) {
		return true
	}
	if isIP {
		for _, p := range r.cidrs {
			if p.Contains(ip) {
				return true
			}
		}
		if r.cfg.BypassLAN && isLocal(ip) {
			return true
		}
	} else if r.cfg.BypassLAN && (host == "localhost" || strings.HasSuffix(host, ".local")) {
		return true
	}
	if r.cfg.Mode == ModeAll {
		return false
	}
	if isIP {
		return r.russianIP(ip)
	}
	return isRussianDomain(host)
}

// Explain says in words why Direct answered the way it did, for the settings screen.
func (r *Router) Explain(hostport string) string {
	if r.Direct(hostport) {
		return "напрямую"
	}
	return "через VPN"
}
