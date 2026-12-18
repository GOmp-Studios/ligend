package route

import (
	"net"
	"net/netip"
	"sync"
)

// IsDNS reports whether hostport is a plain DNS server (port 53).
func IsDNS(hostport string) bool {
	_, p, err := net.SplitHostPort(hostport)
	return err == nil && p == "53"
}

// DNSGuard sends every plain DNS query through the VPN to one chosen server.
// Without it, queries to the provider's DNS (a Russian address, so "direct")
// leave the device untunnelled and reveal the provider.
type DNSGuard struct{ addr *net.UDPAddr }

// NewDNSGuard uses the first valid address of servers, or 1.1.1.1.
func NewDNSGuard(servers []string) *DNSGuard {
	ip := netip.MustParseAddr("1.1.1.1")
	for _, s := range servers {
		if a, err := netip.ParseAddr(s); err == nil {
			ip = a
			break
		}
	}
	return &DNSGuard{addr: &net.UDPAddr{IP: ip.AsSlice(), Port: 53}}
}

// TCP returns the address to dial instead of addr.
func (g *DNSGuard) TCP(addr string) string {
	if IsDNS(addr) {
		return g.addr.String()
	}
	return addr
}

// UDP wraps a tunnel socket: queries go to the guard's server, and answers
// look like they come from the server the app asked.
func (g *DNSGuard) UDP(pc net.PacketConn) net.PacketConn { return &dnsConn{PacketConn: pc, g: g} }

type dnsConn struct {
	net.PacketConn
	g    *DNSGuard
	mu   sync.Mutex
	orig net.Addr
}

func (c *dnsConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if IsDNS(a.String()) {
		c.mu.Lock()
		c.orig = a
		c.mu.Unlock()
		a = c.g.addr
	}
	return c.PacketConn.WriteTo(b, a)
}

func (c *dnsConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := c.PacketConn.ReadFrom(b)
	if err == nil && from.String() == c.g.addr.String() {
		c.mu.Lock()
		if c.orig != nil {
			from = c.orig
		}
		c.mu.Unlock()
	}
	return n, from, err
}
