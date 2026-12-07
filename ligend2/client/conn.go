package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ZakharKutikov/ligend/ligend2/protocol"
)

// tunnelConn is one tunnel request seen as a connection. Downstream chunks
// are read by a goroutine so Read can honour deadlines.
type tunnelConn struct {
	w      *protocol.Writer
	upc    io.Closer
	cancel context.CancelFunc
	in     chan []byte
	err    error // valid after in is closed
	rbuf   []byte
	rdl    deadline
	once   sync.Once
	done   chan struct{}
	stats  *stats
	remote net.Addr
}

type stats struct {
	up, down atomic.Int64
}

// onResult is called once with whether the server accepted the tunnel.
func newTunnelConn(ctx context.Context, cancel context.CancelFunc, up io.WriteCloser, bodyc <-chan bodyResult,
	st *stats, remote net.Addr, onResult func(error)) *tunnelConn {
	c := &tunnelConn{
		w:      protocol.NewWriter(up, nil),
		upc:    up,
		cancel: cancel,
		in:     make(chan []byte, 32),
		done:   make(chan struct{}),
		stats:  st,
		remote: remote,
		rdl:    makeDeadline(),
	}
	go c.readLoop(ctx, bodyc, onResult)
	return c
}

func (c *tunnelConn) readLoop(ctx context.Context, bodyc <-chan bodyResult, onResult func(error)) {
	defer close(c.in)
	var res bodyResult
	select {
	case res = <-bodyc:
	case <-ctx.Done():
		res.err = ctx.Err()
	}
	if res.err != nil {
		c.err = res.err
		onResult(res.err)
		return
	}
	defer res.body.Close()
	rd := protocol.NewReader(res.body)
	first, err := rd.ReadChunk()
	if err == nil && (len(first) != 1 || first[0] != protocol.StatusOK) {
		err = fmt.Errorf("server refused: status %v", first)
		onResult(nil) // the server works, the destination does not
	} else {
		onResult(err)
	}
	if err != nil {
		c.err = err
		return
	}
	for {
		b, err := rd.ReadChunk()
		if err != nil {
			if err != io.EOF {
				c.err = err
			}
			return
		}
		p := make([]byte, len(b))
		copy(p, b)
		select {
		case c.in <- p:
		case <-c.done:
			return
		}
	}
}

// readChunk returns the next downstream chunk.
func (c *tunnelConn) readChunk() ([]byte, error) {
	select {
	case b, ok := <-c.in:
		if !ok {
			if c.err != nil {
				return nil, c.err
			}
			return nil, io.EOF
		}
		c.stats.down.Add(int64(len(b)))
		return b, nil
	case <-c.rdl.wait():
		return nil, os.ErrDeadlineExceeded
	case <-c.done:
		return nil, net.ErrClosed
	}
}

func (c *tunnelConn) Read(p []byte) (int, error) {
	if len(c.rbuf) == 0 {
		b, err := c.readChunk()
		if err != nil {
			return 0, err
		}
		c.rbuf = b
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *tunnelConn) Write(p []byte) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	if err := c.w.WriteChunk(p); err != nil {
		return 0, err
	}
	c.stats.up.Add(int64(len(p)))
	return len(p), nil
}

func (c *tunnelConn) CloseWrite() error { return c.upc.Close() }

func (c *tunnelConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.upc.Close()
		c.cancel()
	})
	return nil
}

func (c *tunnelConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *tunnelConn) RemoteAddr() net.Addr               { return c.remote }
func (c *tunnelConn) SetDeadline(t time.Time) error      { c.rdl.set(t); return nil }
func (c *tunnelConn) SetReadDeadline(t time.Time) error  { c.rdl.set(t); return nil }
func (c *tunnelConn) SetWriteDeadline(t time.Time) error { return nil }

// packetConn carries UDP datagrams, each chunk being addr | payload.
type packetConn struct {
	*tunnelConn
	wmu sync.Mutex
	buf []byte
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		b, err := c.readChunk()
		if err != nil {
			return 0, nil, err
		}
		addr, payload, err := protocol.ReadAddr(b)
		if err != nil {
			continue
		}
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			continue
		}
		return copy(p, payload), ua, nil
	}
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var err error
	if c.buf, err = protocol.AppendAddr(c.buf[:0], addrString(addr)); err != nil {
		return 0, err
	}
	c.buf = append(c.buf, p...)
	if _, err := c.tunnelConn.Write(c.buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

func addrString(a net.Addr) string {
	if ua, ok := a.(*net.UDPAddr); ok {
		ip := ua.IP
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(ua.Port))
	}
	return a.String()
}

// deadline is a resettable timer exposed as a channel.
type deadline struct {
	mu    sync.Mutex
	timer *time.Timer
	ch    chan struct{}
}

func makeDeadline() deadline { return deadline{ch: make(chan struct{})} }

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.ch // timer fired and closed ch
	}
	d.timer = nil
	closed := isClosed(d.ch)
	if t.IsZero() {
		if closed {
			d.ch = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.ch = make(chan struct{})
		}
		ch := d.ch
		d.timer = time.AfterFunc(dur, func() { close(ch) })
		return
	}
	if !closed {
		close(d.ch)
	}
}

func (d *deadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ch
}

func isClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

var errClosed = errors.New("client closed")
