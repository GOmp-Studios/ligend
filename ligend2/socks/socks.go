// Package socks is a minimal local proxy that forwards everything through a
// Ligend client. One port serves SOCKS5 (CONNECT, UDP ASSOCIATE) and HTTP
// (CONNECT and plain requests), detected by the first byte.
package socks

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

type Dialer interface {
	DialTCP(ctx context.Context, addr string) (net.Conn, error)
	DialUDP(ctx context.Context) (net.PacketConn, error)
}

type Server struct {
	D   Dialer
	Log *slog.Logger
}

func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func readAddr(r io.Reader) (string, error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return "", err
	}
	var host string
	switch t[0] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", err
		}
		b := make([]byte, n[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", errors.New("bad address type")
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:])))), nil
}

func appendAddr(b []byte, a net.Addr) []byte {
	var ip net.IP
	var port int
	switch v := a.(type) {
	case *net.UDPAddr:
		ip, port = v.IP, v.Port
	case *net.TCPAddr:
		ip, port = v.IP, v.Port
	}
	if ip4 := ip.To4(); ip4 != nil {
		b = append(append(b, 1), ip4...)
	} else if ip != nil {
		b = append(append(b, 4), ip.To16()...)
	} else {
		b = append(b, 1, 0, 0, 0, 0)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

// bufConn reads through a bufio.Reader that may hold already-peeked bytes.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func (s *Server) handle(raw net.Conn) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	c := &bufConn{Conn: raw, r: bufio.NewReader(raw)}
	first, err := c.r.Peek(1)
	if err != nil {
		return
	}
	if first[0] != 5 {
		s.handleHTTP(c)
		return
	}
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, h[1])); err != nil {
		return
	}
	c.Write([]byte{5, 0}) // no auth
	var req [3]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 {
		return
	}
	addr, err := readAddr(c)
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	switch req[1] {
	case 1:
		s.connect(c, addr)
	case 3:
		s.associate(c)
	default:
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	}
}

func (s *Server) connect(c net.Conn, addr string) {
	rc, err := s.D.DialTCP(context.Background(), addr)
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer rc.Close()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	relay(c, rc)
}

const badGateway = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"

func (s *Server) handleHTTP(c *bufConn) {
	req, err := http.ReadRequest(c.r)
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	host := req.Host
	if req.Method == http.MethodConnect {
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(host, "443")
		}
		rc, err := s.D.DialTCP(context.Background(), host)
		if err != nil {
			io.WriteString(c, badGateway)
			return
		}
		defer rc.Close()
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		relay(c, rc)
		return
	}
	// Plain HTTP: forward this request, then the connection is done.
	if req.URL.Host != "" {
		host = req.URL.Host
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "80")
	}
	rc, err := s.D.DialTCP(context.Background(), host)
	if err != nil {
		io.WriteString(c, badGateway)
		return
	}
	defer rc.Close()
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.Close = true
	req.RequestURI = ""
	if err := req.Write(rc); err != nil {
		return
	}
	io.Copy(c, rc)
}

// relay copies both ways until each side is done.
func relay(c, rc net.Conn) {
	done := make(chan struct{})
	go func() {
		io.Copy(rc, c)
		if cw, ok := rc.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		close(done)
	}()
	io.Copy(c, rc)
	c.Close()
	<-done
}

// associate relays UDP for the lifetime of the control connection.
func (s *Server) associate(c net.Conn) {
	lip := c.LocalAddr().(*net.TCPAddr).IP
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: lip})
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer pc.Close()
	rc, err := s.D.DialUDP(context.Background())
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer rc.Close()
	c.Write(appendAddr([]byte{5, 0, 0}, pc.LocalAddr()))

	var (
		mu   sync.Mutex
		peer *net.UDPAddr
	)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 4 || buf[2] != 0 { // no fragmentation support
				continue
			}
			mu.Lock()
			peer = from
			mu.Unlock()
			r := &sliceReader{b: buf[3:n]}
			addr, err := readAddr(r)
			if err != nil {
				continue
			}
			// Domains are resolved by the server, never locally.
			var dst net.Addr = hostAddr(addr)
			if ap, err := netip.ParseAddrPort(addr); err == nil {
				dst = net.UDPAddrFromAddrPort(ap)
			}
			rc.WriteTo(r.b, dst)
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		out := make([]byte, 0, 65535+32)
		for {
			n, from, err := rc.ReadFrom(buf)
			if err != nil {
				c.Close()
				return
			}
			mu.Lock()
			p := peer
			mu.Unlock()
			if p == nil {
				continue
			}
			out = appendAddr(append(out[:0], 0, 0, 0), from)
			out = append(out, buf[:n]...)
			pc.WriteToUDP(out, p)
		}
	}()
	io.Copy(io.Discard, c)
}

type sliceReader struct{ b []byte }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// hostAddr is a net.Addr for an unresolved host:port.
type hostAddr string

func (h hostAddr) Network() string { return "udp" }
func (h hostAddr) String() string  { return string(h) }
