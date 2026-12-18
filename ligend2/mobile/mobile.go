// Package mobile is the gomobile API used by the Android app.
//
// The app (Android VpnService or iOS Packet Tunnel extension) creates the
// VPN interface and passes its file descriptor to Start. Traffic from the TUN goes through a
// userspace TCP/IP stack and every TCP/UDP flow becomes a Ligend tunnel.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/ZakharKutikov/ligend/ligend2/client"
	"github.com/ZakharKutikov/ligend/ligend2/profile"
	"github.com/ZakharKutikov/ligend/ligend2/protocol"
	"github.com/ZakharKutikov/ligend/ligend2/route"
	"github.com/ZakharKutikov/ligend/ligend2/vless"
	"github.com/ZakharKutikov/ligend/ligend2/vless/xray"
)

var (
	mu      sync.Mutex
	cur     *session
	logs    = &ring{max: 200}
	logger  = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	started time.Time
)

type session struct {
	c   *client.Client // Ligend server, or nil
	vx  *xray.Client   // vless:// server, or nil
	t   *tunnel.Tunnel
	st  *stack.Stack
	dev io.Closer
}

type backend interface {
	DialTCP(ctx context.Context, addr string) (net.Conn, error)
	DialUDP(ctx context.Context) (net.PacketConn, error)
}

// proxy adapts a server to tun2socks and sends the traffic the router marks
// as direct straight out. The app is excluded from its own VPN, so a plain
// socket goes out of the real network.
type proxy struct {
	be   backend
	r    *route.Router
	dns  *route.DNSGuard // nil: DNS is routed like everything else
	ipv6 bool           // false: IPv6 that would go through the VPN fails at once
}

var errNoIPv6 = errors.New("ipv6 is off")

// blockV6 refuses tunnelled IPv6 immediately, so apps fall back to IPv4
// without waiting for a timeout.
func (p proxy) blockV6(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !p.ipv6 && ip.IsValid() && ip.Is6()
}

func (p proxy) DialContext(ctx context.Context, m *M.Metadata) (net.Conn, error) {
	addr := m.DestinationAddress()
	if p.dns != nil && route.IsDNS(addr) {
		return p.be.DialTCP(ctx, p.dns.TCP(addr))
	}
	if p.r.Direct(addr) {
		return (&net.Dialer{KeepAlive: client.KeepAlive()}).DialContext(ctx, "tcp", addr)
	}
	if p.blockV6(m.DstIP) {
		return nil, errNoIPv6
	}
	return p.be.DialTCP(ctx, addr)
}

func (p proxy) DialUDP(m *M.Metadata) (net.PacketConn, error) {
	addr := m.DestinationAddress()
	if p.dns != nil && route.IsDNS(addr) {
		pc, err := p.be.DialUDP(context.Background())
		if err != nil {
			return nil, err
		}
		return p.dns.UDP(pc), nil
	}
	if p.r.Direct(addr) {
		return net.ListenPacket("udp", "")
	}
	if p.blockV6(m.DstIP) {
		return nil, errNoIPv6
	}
	return p.be.DialUDP(context.Background())
}

// Settings is changed from the app with SetSettings (JSON) and read on Start.
type settings struct {
	Route         string        `json:"route"` // "smart" (default) or "all"
	BypassLAN     *bool         `json:"bypass_lan"`
	DirectDomains []string      `json:"direct_domains"`
	ProxyDomains  []string      `json:"proxy_domains"`
	DirectCIDRs   []string      `json:"direct_cidrs"`
	DNS           []string      `json:"dns"`     // DNS servers of the VPN interface; the first one also receives all DNS
	DNSVPN        *bool         `json:"dns_vpn"` // all plain DNS through the VPN (default on)
	IPv6          bool          `json:"ipv6"`    // send IPv6 through the VPN; off = it fails fast
	Proto         client.Tuning `json:"proto"`
}

var cfg = settings{Route: route.ModeSmart, Proto: client.DefaultTuning()}

// SetSettings applies settings from JSON on the next Start. Missing fields keep
// their defaults.
func SetSettings(js string) error {
	n := settings{Route: route.ModeSmart, Proto: client.DefaultTuning()}
	if err := json.Unmarshal([]byte(js), &n); err != nil {
		return err
	}
	if n.Route != route.ModeAll {
		n.Route = route.ModeSmart
	}
	n.Proto = n.Proto.Clean()
	n.DNS = cleanDNS(n.DNS)
	mu.Lock()
	cfg = n
	mu.Unlock()
	return nil
}

// cleanDNS keeps up to four valid addresses; none valid gives the defaults.
func cleanDNS(in []string) []string {
	var out []string
	for _, s := range in {
		if _, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && len(out) < 4 {
			out = append(out, strings.TrimSpace(s))
		}
	}
	if len(out) == 0 {
		out = []string{"1.1.1.1", "8.8.8.8"}
	}
	return out
}

// NormalizeSettings fills defaults, clamps values and returns the settings as JSON.
// The app stores what it returns; "{}" gives the defaults.
func NormalizeSettings(js string) (string, error) {
	n := settings{Route: route.ModeSmart, Proto: client.DefaultTuning()}
	if strings.TrimSpace(js) != "" {
		if err := json.Unmarshal([]byte(js), &n); err != nil {
			return "", err
		}
	}
	if n.Route != route.ModeAll {
		n.Route = route.ModeSmart
	}
	if n.BypassLAN == nil {
		t := true
		n.BypassLAN = &t
	}
	if n.DNSVPN == nil {
		t := true
		n.DNSVPN = &t
	}
	n.DNS = cleanDNS(n.DNS)
	n.Proto = n.Proto.Clean()
	b, err := json.Marshal(n)
	return string(b), err
}

// CheckRoute says how host or host:port would travel with the given settings JSON.
func CheckRoute(js, host string) string {
	var n settings
	if json.Unmarshal([]byte(js), &n) != nil {
		n.Route = route.ModeSmart
	}
	return n.router().Explain(strings.TrimSpace(host))
}

// RuRanges is the number of Russian IP ranges built into the app.
func RuRanges() int { return route.New(route.Config{Mode: route.ModeSmart}).RussianRanges() }

func (c settings) router() *route.Router {
	lan := c.BypassLAN == nil || *c.BypassLAN
	return route.New(route.Config{Mode: c.Route, BypassLAN: lan,
		DirectDomains: c.DirectDomains, ProxyDomains: c.ProxyDomains, DirectCIDRs: c.DirectCIDRs})
}

// keys returns the Ligend links and the first vless link in text.
func parse(text string) ([]*protocol.Link, *vless.Link, error) {
	keys, err := profile.Keys(text)
	if err != nil {
		return nil, nil, err
	}
	var ls []*protocol.Link
	var vl *vless.Link
	for _, k := range keys {
		if strings.HasPrefix(k, vless.Scheme+"://") {
			if l, err := vless.Parse(k); err == nil && vl == nil {
				vl = l
			}
		} else if l, err := protocol.ParseLink(k); err == nil {
			ls = append(ls, l)
		}
	}
	return ls, vl, nil
}

// Start connects using one or more links (newline separated) and serves
// the TUN file descriptor fd. It blocks until a working route is found.
func Start(links string, fd int, mtu int) error {
	mu.Lock()
	defer mu.Unlock()
	if cur != nil {
		return errors.New("already running")
	}
	ls, vl, err := parse(links)
	if err != nil {
		return err
	}
	var c *client.Client
	var vx *xray.Client
	var be backend
	closeBE := func() {}
	if len(ls) > 0 { // Ligend servers first; vless only when it is all there is
		client.SetTuning(cfg.Proto)
		if c, err = client.New(ls, logger); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		err = c.Start(ctx)
		cancel()
		if err != nil {
			c.Close()
			return fmt.Errorf("no working server: %w", err)
		}
		be, closeBE = c, func() { c.Close() }
	} else {
		if vx, err = xray.Start(vl, nil); err != nil {
			return fmt.Errorf("vless: %w", err)
		}
		be, closeBE = vx, func() { vx.Close() }
	}
	if mtu <= 0 {
		mtu = 1500
	}
	dev, devCloser, err := openTUN(fd, mtu)
	if err != nil {
		closeBE()
		return err
	}
	px := proxy{be: be, r: cfg.router(), ipv6: cfg.IPv6}
	if cfg.DNSVPN == nil || *cfg.DNSVPN {
		px.dns = route.NewDNSGuard(cfg.DNS)
	}
	t := tunnel.New(px, statistic.DefaultManager)
	t.SetUDPTimeout(30 * time.Second)
	t.ProcessAsync()
	st, err := core.CreateStack(&core.Config{LinkEndpoint: dev, TransportHandler: t})
	if err != nil {
		t.Close()
		devCloser.Close()
		closeBE()
		return err
	}
	cur = &session{c: c, vx: vx, t: t, st: st, dev: devCloser}
	started = time.Now()
	return nil
}

// Stop disconnects and releases the TUN descriptor.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if cur == nil {
		return
	}
	cur.st.Close()
	cur.t.Close()
	cur.dev.Close()
	if cur.c != nil {
		cur.c.Close()
	}
	if cur.vx != nil {
		cur.vx.Close()
	}
	cur = nil
	logger.Info("stopped")
}

func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return cur != nil
}

// Reselect re-tests servers, e.g. after switching between Wi-Fi and mobile data.
func Reselect() {
	mu.Lock()
	defer mu.Unlock()
	if cur != nil && cur.c != nil {
		cur.c.Reselect()
	}
}

// Status returns JSON: running, server, addr, mode, rtt_ms, up, down, since.
func Status() string {
	mu.Lock()
	defer mu.Unlock()
	s := map[string]any{"running": cur != nil}
	if cur != nil && cur.c != nil {
		up, down := cur.c.Traffic()
		s["up"], s["down"], s["since"] = up, down, started.Unix()
		if r := cur.c.Active(); r != nil {
			s["server"], s["addr"], s["mode"], s["rtt_ms"] = r.Name(), r.Addr(), r.Mode, r.RTT.Milliseconds()
		}
	} else if cur != nil {
		up, down := cur.vx.Traffic()
		s["up"], s["down"], s["since"] = up, down, started.Unix()
		s["server"], s["addr"], s["mode"] = cur.vx.Link.Name, cur.vx.Link.Addr(), "vless"
	}
	b, _ := json.Marshal(s)
	return string(b)
}

// Test checks every route of the given links and returns a JSON array.
func Test(links string) string {
	ls, vl, err := parse(links)
	if err != nil {
		b, _ := json.Marshal([]map[string]any{{"error": err.Error()}})
		return string(b)
	}
	var out []map[string]any
	if vl != nil { // vless: time to open a TCP connection to the server
		m := map[string]any{"name": vl.Name, "addr": vl.Addr(), "mode": "vless"}
		t0 := time.Now()
		if c, err := net.DialTimeout("tcp", vl.Addr(), 5*time.Second); err == nil {
			c.Close()
			m["rtt_ms"] = time.Since(t0).Milliseconds()
		} else {
			m["error"] = err.Error()
		}
		out = append(out, m)
	}
	if len(ls) == 0 {
		b, _ := json.Marshal(out)
		return string(b)
	}
	c, _ := client.New(ls, logger)
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, r := range c.Test(ctx) {
		m := map[string]any{"name": r.Name, "addr": r.Addr, "mode": r.Mode, "rtt_ms": r.RTT.Milliseconds()}
		if r.Err != nil {
			m["error"] = r.Err.Error()
		}
		out = append(out, m)
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// ParseLinks validates text with links or a subscription body and returns
// a JSON array of {name, addr, mode, link}.
func ParseLinks(text string) (string, error) {
	keys, err := profile.Keys(text)
	if err != nil {
		return "", err
	}
	var out []map[string]string
	for _, k := range keys {
		if strings.HasPrefix(k, vless.Scheme+"://") {
			l, _ := vless.Parse(k)
			out = append(out, map[string]string{"name": l.Name, "addr": l.Addr(), "mode": "vless/" + l.Transport(), "link": l.Raw})
		} else if l, err := protocol.ParseLink(k); err == nil {
			out = append(out, map[string]string{"name": l.Name, "addr": l.Addr, "mode": l.Mode, "link": l.String()})
		}
	}
	b, _ := json.Marshal(out)
	return string(b), nil
}

// FetchSubscription downloads a subscription and returns its links, one per line.
func FetchSubscription(url string) (string, error) {
	keys, err := profile.FetchKeys(url)
	if err != nil {
		return "", err
	}
	return strings.Join(keys, "\n"), nil
}

type closerFunc func()

func (f closerFunc) Close() error { f(); return nil }

// Logs returns recent log lines.
func Logs() string { return logs.String() }

type ring struct {
	mu    sync.Mutex
	max   int
	lines []string
}

func (r *ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, strings.TrimRight(string(p), "\n"))
	if len(r.lines) > r.max {
		r.lines = r.lines[len(r.lines)-r.max:]
	}
	return len(p), nil
}

func (r *ring) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.lines, "\n")
}
