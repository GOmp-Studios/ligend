//go:build windows

package desktop

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ZakharKutikov/ligend/ligend2/client"
	"github.com/ZakharKutikov/ligend/ligend2/route"
)

const (
	ModeTUN   = "tun"   // all traffic through a virtual adapter
	ModeProxy = "proxy" // system proxy, apps that honour it (browsers)
)

// Config is persisted in %APPDATA%\Ligend\config.json.
type Config struct {
	Links     []string `json:"links"`
	SubURL    string   `json:"sub_url"`
	Selected  int      `json:"selected"` // -1 = auto
	Mode      string   `json:"mode"`
	ProxyPort int      `json:"proxy_port"`

	Settings Settings `json:"settings"`

	// Set while we own the system proxy, so a crash can be undone at start.
	SavedProxy *ProxyState `json:"saved_proxy,omitempty"`
}

// Settings is everything the settings screen changes, besides Mode and ProxyPort.
type Settings struct {
	Route       string   `json:"route"`        // route.ModeSmart | route.ModeAll
	BypassLAN   bool     `json:"bypass_lan"`   // local network never goes through the VPN
	AutoConnect bool     `json:"auto_connect"` // connect when the app starts
	DNS         []string `json:"dns"`          // DNS servers of the tunnel adapter
	MTU         int      `json:"mtu"`          // tunnel adapter MTU
	IPv6        bool     `json:"ipv6"`         // capture IPv6 too; off = IPv6 bypasses the VPN
	DNSVPN      *bool    `json:"dns_vpn"`      // every plain DNS query goes through the VPN (no provider DNS leak)
	ProxyPort   int      `json:"proxy_port"`   // local proxy port in "browsers only" mode

	DirectDomains []string `json:"direct_domains"`
	ProxyDomains  []string `json:"proxy_domains"`
	DirectCIDRs   []string `json:"direct_cidrs"`

	Proto client.Tuning `json:"proto"` // Ligend protocol
}

func defaultSettings() Settings {
	return Settings{
		Route: route.ModeSmart, BypassLAN: true, IPv6: true, MTU: 1500, ProxyPort: 10808,
		DNS:   []string{"1.1.1.1", "8.8.8.8"},
		Proto: client.DefaultTuning(),
	}
}

// lines trims, drops blanks and duplicates, and keeps at most 500 entries.
func lines(in []string, ok func(string) bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] || (ok != nil && !ok(s)) || len(out) >= 500 {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func isCIDR(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

// clean puts every value into its allowed range.
func (s Settings) dnsVPN() bool { return s.DNSVPN == nil || *s.DNSVPN }

func (s Settings) clean() Settings {
	if s.DNSVPN == nil {
		t := true
		s.DNSVPN = &t
	}
	if s.Route != route.ModeAll {
		s.Route = route.ModeSmart
	}
	s.DNS = lines(s.DNS, func(v string) bool { _, err := netip.ParseAddr(v); return err == nil })
	if len(s.DNS) == 0 {
		s.DNS = defaultSettings().DNS
	}
	if len(s.DNS) > 4 {
		s.DNS = s.DNS[:4]
	}
	s.MTU = max(1280, min(1500, s.MTU))
	if s.ProxyPort < 1024 || s.ProxyPort > 65535 {
		s.ProxyPort = 10808
	}
	s.DirectDomains = lines(s.DirectDomains, nil)
	s.ProxyDomains = lines(s.ProxyDomains, nil)
	s.DirectCIDRs = lines(s.DirectCIDRs, isCIDR)
	s.Proto = s.Proto.Clean()
	return s
}

func (s Settings) routeConfig() route.Config {
	return route.Config{Mode: s.Route, BypassLAN: s.BypassLAN,
		DirectDomains: s.DirectDomains, ProxyDomains: s.ProxyDomains, DirectCIDRs: s.DirectCIDRs}
}

var cfgMu sync.Mutex

func dataDir() string {
	dir := os.Getenv("APPDATA")
	if dir == "" {
		dir, _ = os.UserConfigDir()
	}
	return filepath.Join(dir, "Ligend")
}

func loadConfig() *Config {
	c := &Config{Selected: -1, Mode: ModeTUN, ProxyPort: 10808, Settings: defaultSettings()}
	if b, err := os.ReadFile(filepath.Join(dataDir(), "config.json")); err == nil {
		json.Unmarshal(b, c)
	}
	if c.Mode != ModeProxy {
		c.Mode = ModeTUN
	}
	if c.ProxyPort <= 0 || c.ProxyPort > 65535 {
		c.ProxyPort = 10808
	}
	if c.Settings.ProxyPort == 0 {
		c.Settings.ProxyPort = c.ProxyPort // older config
	}
	c.Settings = c.Settings.clean()
	c.ProxyPort = c.Settings.ProxyPort
	return c
}

func (c *Config) save() error {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := filepath.Join(dataDir(), "config.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dataDir(), "config.json"))
}
