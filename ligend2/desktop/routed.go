//go:build windows

package desktop

import (
	"context"
	"net"

	"github.com/ZakharKutikov/ligend/ligend2/client"
	"github.com/ZakharKutikov/ligend/ligend2/route"
)

// backend is a connected server: the Ligend client or an xray-core instance.
type backend interface {
	DialTCP(ctx context.Context, addr string) (net.Conn, error)
	DialUDP(ctx context.Context) (net.PacketConn, error)
}

// routed sends each connection straight out or through the Ligend client,
// following the router. The tunnel adapter and the local proxy both use it.
type routed struct {
	c      backend
	r      *route.Router
	direct client.DialFunc // TCP out of the physical interface
	// udp opens a UDP socket out of the physical interface; v4 picks the family.
	udp func(v4 bool) (net.PacketConn, error)
	// dns, when set, sends all plain DNS through the VPN to one server.
	dns *route.DNSGuard
}

func (d *routed) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	if d.dns != nil && route.IsDNS(addr) {
		return d.c.DialTCP(ctx, d.dns.TCP(addr))
	}
	if d.r.Direct(addr) {
		return d.direct(ctx, "tcp", addr)
	}
	return d.c.DialTCP(ctx, addr)
}

// DialUDP is used by the local proxy, which does not know the destination
// yet, so its UDP always goes through the VPN.
func (d *routed) DialUDP(ctx context.Context) (net.PacketConn, error) {
	return d.c.DialUDP(ctx)
}

// dialUDPTo is used by the tunnel adapter, where the destination is known.
func (d *routed) dialUDPTo(ctx context.Context, addr string, v4 bool) (net.PacketConn, error) {
	if d.dns != nil && route.IsDNS(addr) {
		pc, err := d.c.DialUDP(ctx)
		if err != nil {
			return nil, err
		}
		return d.dns.UDP(pc), nil
	}
	if d.udp != nil && d.r.Direct(addr) {
		return d.udp(v4)
	}
	return d.c.DialUDP(ctx)
}
