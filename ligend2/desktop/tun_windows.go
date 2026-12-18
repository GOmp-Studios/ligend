//go:build windows

package desktop

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"golang.org/x/sys/windows"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/ZakharKutikov/ligend/ligend2/client"
	"github.com/ZakharKutikov/ligend/ligend2/protocol"
)

const (
	tunName = "Ligend"
	// IP_UNICAST_IF / IPV6_UNICAST_IF: send through a given interface
	// regardless of the routing table.
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

var (
	tunAddr4 = netip.MustParsePrefix("172.19.0.1/30")
	tunAddr6 = netip.MustParsePrefix("fdfe:dcba:9876::1/126")
)

// ensureWintun puts wintun.dll next to the executable, where the loader looks.
func ensureWintun() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if b, err := os.ReadFile(path); err == nil && len(b) == len(wintunDLL) {
		return nil
	}
	return os.WriteFile(path, wintunDLL, 0o644)
}

// physicalIndex returns the interface index of the best default route that
// is not our tunnel.
func physicalIndex(family winipcfg.AddressFamily, tun winipcfg.LUID) (uint32, bool) {
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return 0, false
	}
	best, bestMetric, found := uint32(0), uint32(1<<31), false
	for _, r := range rows {
		if r.DestinationPrefix.PrefixLength != 0 || r.InterfaceLUID == tun {
			continue
		}
		metric := r.Metric
		if iface, err := r.InterfaceLUID.IPInterface(family); err == nil {
			metric += iface.Metric
		}
		if metric < bestMetric {
			best, bestMetric, found = r.InterfaceIndex, metric, true
		}
	}
	return best, found
}

// boundDialer connects to servers through the physical interface so the
// connections do not loop back into our own tunnel. Server hostnames are
// resolved once, before the tunnel takes over DNS.
type boundDialer struct {
	mu    sync.Mutex
	cache map[string][]netip.Addr
	tun   winipcfg.LUID
}

func newBoundDialer(links []*protocol.Link) *boundDialer {
	d := &boundDialer{cache: map[string][]netip.Addr{}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, l := range links {
		for _, ep := range l.Endpoints() {
			host, _, err := net.SplitHostPort(ep)
			if err != nil || d.cache[host] != nil {
				continue
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				d.cache[host] = []netip.Addr{ip}
				continue
			}
			if ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host); err == nil {
				d.cache[host] = ips
			}
		}
	}
	return d
}

func (d *boundDialer) control(v4 bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			h := windows.Handle(fd)
			if v4 {
				idx, ok := physicalIndex(windows.AF_INET, d.tun)
				if !ok {
					return
				}
				// IPv4 expects the index in network byte order.
				be := idx>>24 | (idx>>8)&0xff00 | (idx<<8)&0xff0000 | idx<<24
				serr = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, int(be))
			} else {
				idx, ok := physicalIndex(windows.AF_INET6, d.tun)
				if !ok {
					return
				}
				serr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, int(idx))
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

func (d *boundDialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	ips := d.cache[host]
	d.mu.Unlock()
	if len(ips) == 0 {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	var first error
	for _, ip := range ips {
		ip = ip.Unmap()
		nd := net.Dialer{KeepAlive: client.KeepAlive(), Control: d.control(ip.Is4())}
		c, err := nd.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		if first == nil {
			first = err
		}
	}
	if first == nil {
		first = fmt.Errorf("no address for %s", host)
	}
	return nil, first
}

// nativeRW adapts the wintun device to io.ReadWriter, one packet per call.
type nativeRW struct {
	nt     *wgtun.NativeTun
	rmu    sync.Mutex
	wmu    sync.Mutex
	rSizes []int
	rBufs  [][]byte
	wBufs  [][]byte
}

func (t *nativeRW) Read(p []byte) (int, error) {
	t.rmu.Lock()
	defer t.rmu.Unlock()
	t.rBufs[0] = p
	if _, err := t.nt.Read(t.rBufs, t.rSizes, 0); err != nil {
		return 0, err
	}
	return t.rSizes[0], nil
}

func (t *nativeRW) Write(p []byte) (int, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	t.wBufs[0] = p
	if _, err := t.nt.Write(t.wBufs, 0); err != nil {
		return 0, err
	}
	return len(p), nil
}

// tunSession is a running system-wide tunnel.
type tunSession struct {
	nt *wgtun.NativeTun
	st *stack.Stack
	t  *tunnel.Tunnel
}

// proxyAdapter hands every TCP/UDP flow from the tunnel to the router, which
// sends it straight out or through the client.
type proxyAdapter struct{ d *routed }

func (p proxyAdapter) DialContext(ctx context.Context, m *M.Metadata) (net.Conn, error) {
	return p.d.DialTCP(ctx, m.DestinationAddress())
}

func (p proxyAdapter) DialUDP(m *M.Metadata) (net.PacketConn, error) {
	return p.d.dialUDPTo(context.Background(), m.DestinationAddress(), m.DstIP.Unmap().Is4())
}

// listenUDP opens a UDP socket bound to the physical interface.
func (d *boundDialer) listenUDP(v4 bool) (net.PacketConn, error) {
	network := "udp6"
	if v4 {
		network = "udp4"
	}
	lc := net.ListenConfig{Control: d.control(v4)}
	return lc.ListenPacket(context.Background(), network, "")
}

// startTUN creates the adapter, routes all traffic and DNS into it and
// connects it to the client. bd learns the adapter LUID to exclude it.
func startTUN(d *routed, bd *boundDialer, set Settings) (*tunSession, error) {
	var dns []netip.Addr
	for _, v := range set.DNS {
		if a, err := netip.ParseAddr(v); err == nil {
			dns = append(dns, a)
		}
	}
	mtu := set.MTU
	if err := ensureWintun(); err != nil {
		return nil, fmt.Errorf("wintun: %w", err)
	}
	dev, err := wgtun.CreateTUN(tunName, mtu)
	if err != nil {
		return nil, fmt.Errorf("создать сетевой адаптер: %w (нужны права администратора)", err)
	}
	nt := dev.(*wgtun.NativeTun)
	luid := winipcfg.LUID(nt.LUID())
	bd.mu.Lock()
	bd.tun = luid
	bd.mu.Unlock()

	fail := func(err error) (*tunSession, error) {
		nt.Close()
		return nil, err
	}
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{tunAddr4}); err != nil {
		return fail(fmt.Errorf("адрес адаптера: %w", err))
	}
	// Split default routes win over the real default route without touching it.
	routes4 := []*winipcfg.RouteData{
		{Destination: netip.MustParsePrefix("0.0.0.0/1"), NextHop: netip.IPv4Unspecified()},
		{Destination: netip.MustParsePrefix("128.0.0.0/1"), NextHop: netip.IPv4Unspecified()},
	}
	if err := luid.SetRoutesForFamily(windows.AF_INET, routes4); err != nil {
		return fail(fmt.Errorf("маршруты: %w", err))
	}
	if err := luid.SetDNS(windows.AF_INET, dns, nil); err != nil {
		return fail(fmt.Errorf("DNS: %w", err))
	}
	// IPv6 is optional: some systems have it disabled, and the user may turn it off.
	if set.IPv6 && luid.SetIPAddressesForFamily(windows.AF_INET6, []netip.Prefix{tunAddr6}) == nil {
		luid.SetRoutesForFamily(windows.AF_INET6, []*winipcfg.RouteData{
			{Destination: netip.MustParsePrefix("::/1"), NextHop: netip.IPv6Unspecified()},
			{Destination: netip.MustParsePrefix("8000::/1"), NextHop: netip.IPv6Unspecified()},
		})
	}
	// Lowest metric so Windows prefers the tunnel's DNS servers.
	for _, fam := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if iface, err := luid.IPInterface(fam); err == nil {
			iface.UseAutomaticMetric = false
			iface.Metric = 0
			iface.Set()
		}
	}

	ep, err := iobased.New(&nativeRW{nt: nt, rSizes: make([]int, 1), rBufs: make([][]byte, 1), wBufs: make([][]byte, 1)}, uint32(mtu), 0)
	if err != nil {
		return fail(err)
	}
	t := tunnel.New(proxyAdapter{d}, statistic.DefaultManager)
	t.SetUDPTimeout(30 * time.Second)
	t.ProcessAsync()
	st, err := core.CreateStack(&core.Config{LinkEndpoint: ep, TransportHandler: t})
	if err != nil {
		t.Close()
		return fail(err)
	}
	return &tunSession{nt: nt, st: st, t: t}, nil
}

func (s *tunSession) Close() {
	s.st.Close()
	s.t.Close()
	s.nt.Close() // removes the adapter together with its routes and DNS
}
