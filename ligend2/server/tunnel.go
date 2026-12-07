package server

import (
	"context"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ZakharKutikov/ligend/ligend2/protocol"
)

const (
	headerTimeout = 30 * time.Second
	udpIdle       = 3 * time.Minute
	maxProbe      = 1 << 20
)

var errForbidden = errors.New("destination not allowed")

type countReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// serveTunnel runs one tunnel: it reads the request header from up, then
// relays between the client and the requested destination until either
// side is done. down must already have response headers sent.
func (s *Server) serveTunnel(ctx context.Context, u *user, up io.ReadCloser, down io.Writer, flush func()) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(u.ctx, cancel)
	defer stop()
	context.AfterFunc(ctx, func() { up.Close() })

	u.conns.Add(1)
	defer u.conns.Add(-1)
	u.seen.Store(time.Now().Unix())

	rd := protocol.NewReader(countReader{up, &u.up})
	wr := protocol.NewWriter(countWriter{down, &u.down}, flush)

	t := time.AfterFunc(headerTimeout, cancel)
	first, err := rd.ReadChunk()
	t.Stop()
	if err != nil {
		return
	}
	h, err := protocol.ParseHeader(first)
	if err != nil {
		s.log.Debug("bad tunnel header", "client", u.name, "error", err)
		return
	}

	// Idle keepalive so CDNs and NATs do not drop quiet tunnels.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(20+mrand.IntN(20)) * time.Second):
				if wr.WritePadding(16+mrand.IntN(112)) != nil {
					cancel()
					return
				}
			}
		}
	}()

	switch h.Cmd {
	case protocol.CmdTCP:
		s.relayTCP(ctx, cancel, h.Addr, rd, wr)
	case protocol.CmdUDP:
		s.relayUDP(ctx, cancel, rd, wr)
	case protocol.CmdProbe:
		wr.WriteChunk([]byte{protocol.StatusOK})
		wr.WritePadding(int(min(h.N, maxProbe)))
	}
}

func (s *Server) relayTCP(ctx context.Context, cancel context.CancelFunc, addr string, rd *protocol.Reader, wr *protocol.Writer) {
	dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := s.dialer.DialContext(dctx, "tcp", addr)
	dcancel()
	if err != nil {
		st := byte(protocol.StatusDialFailed)
		if errors.Is(err, errForbidden) {
			st = protocol.StatusForbidden
		}
		wr.WriteChunk([]byte{st})
		return
	}
	defer conn.Close()
	context.AfterFunc(ctx, func() { conn.Close() })
	if err := wr.WriteChunk([]byte{protocol.StatusOK}); err != nil {
		return
	}

	go func() {
		for {
			b, err := rd.ReadChunk()
			if err != nil {
				if err == io.EOF {
					if tc, ok := conn.(*net.TCPConn); ok {
						tc.CloseWrite()
						return
					}
				}
				cancel()
				return
			}
			if _, err := conn.Write(b); err != nil {
				cancel()
				return
			}
		}
	}()

	buf := make([]byte, protocol.MaxChunk)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if werr := wr.WriteChunk(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) relayUDP(ctx context.Context, cancel context.CancelFunc, rd *protocol.Reader, wr *protocol.Writer) {
	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		wr.WriteChunk([]byte{protocol.StatusDialFailed})
		return
	}
	defer pc.Close()
	context.AfterFunc(ctx, func() { pc.Close() })
	if err := wr.WriteChunk([]byte{protocol.StatusOK}); err != nil {
		return
	}

	var lastAct atomic.Int64
	lastAct.Store(time.Now().UnixNano())

	go func() {
		resolved := map[string]*net.UDPAddr{}
		for {
			b, err := rd.ReadChunk()
			if err != nil {
				cancel()
				return
			}
			addr, payload, err := protocol.ReadAddr(b)
			if err != nil {
				continue
			}
			ua := resolved[addr]
			if ua == nil {
				ua, err = s.resolveUDP(ctx, addr)
				if err != nil {
					continue
				}
				if len(resolved) > 256 {
					clear(resolved)
				}
				resolved[addr] = ua
			}
			lastAct.Store(time.Now().UnixNano())
			pc.WriteToUDP(payload, ua)
		}
	}()

	buf := make([]byte, 64*1024)
	out := make([]byte, 0, 64*1024+32)
	for {
		pc.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if time.Since(time.Unix(0, lastAct.Load())) > udpIdle {
					return
				}
				continue
			}
			return
		}
		lastAct.Store(time.Now().UnixNano())
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		out, _ = protocol.AppendAddr(out[:0], from.String())
		out = append(out, buf[:n]...)
		if wr.WriteChunk(out) != nil {
			return
		}
	}
}

func (s *Server) resolveUDP(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("resolve failed")
	}
	ip := ips[0].Unmap()
	for _, a := range ips {
		if a.Is4() || a.Is4In6() {
			ip = a.Unmap()
			break
		}
	}
	if !s.allowed(ip) {
		return nil, errForbidden
	}
	return net.ResolveUDPAddr("udp", net.JoinHostPort(ip.String(), port))
}

func (s *Server) allowed(ip netip.Addr) bool {
	if s.allowPrivate.Load() {
		return true
	}
	ip = ip.Unmap()
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip))
}

// dialControl rejects connections to private and local networks.
func (s *Server) dialControl(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !s.allowed(ap.Addr()) {
		return errForbidden
	}
	return nil
}
