// Package client implements the Ligend v2 client: it picks the best
// working server/mode from one or more links and opens tunnels through it.
package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ZakharKutikov/ligend/ligend2/protocol"
)

// The probe is larger than the ~16 KB after which some DPI freezes connections.
const failWindow = 30 * time.Second

// Route is a usable (endpoint, mode) combination.
type Route struct {
	ep   *endpoint
	Mode string
	RTT  time.Duration
}

func (r *Route) Name() string { return r.ep.link.Name }
func (r *Route) Addr() string { return r.ep.addr }

// Result of testing one route.
type Result struct {
	Name, Addr, Mode string
	RTT              time.Duration
	Err              error
}

type Client struct {
	log    *slog.Logger
	routes []*Route // candidates, one per endpoint and mode
	stats  stats

	mu        sync.RWMutex
	active    *Route
	selecting atomic.Bool
	fails     []time.Time
	closed    atomic.Bool
}

var defaultDialer = &net.Dialer{KeepAlive: 30 * time.Second}

// New creates a client for the given links. Call Start before dialing.
func New(links []*protocol.Link, log *slog.Logger) (*Client, error) {
	return NewWithDialer(links, log, defaultDialer.DialContext)
}

// NewWithDialer is New with a custom function for connecting to servers,
// e.g. one that binds sockets to the physical interface under a system VPN.
func NewWithDialer(links []*protocol.Link, log *slog.Logger, dial DialFunc) (*Client, error) {
	if len(links) == 0 {
		return nil, errors.New("no links")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &Client{log: log}
	for _, l := range links {
		for _, addr := range l.Endpoints() {
			ep := newEndpoint(l, addr, dial)
			mode := l.Mode
			if m := tun().Mode; m != "" {
				mode = m
			}
			switch mode {
			case protocol.ModeAuto:
				c.routes = append(c.routes, &Route{ep: ep, Mode: protocol.ModeStream}, &Route{ep: ep, Mode: protocol.ModeSplit})
			default:
				c.routes = append(c.routes, &Route{ep: ep, Mode: mode})
			}
		}
	}
	return c, nil
}

// Start tests all routes and activates the best one.
func (c *Client) Start(ctx context.Context) error {
	_, err := c.selectRoute(ctx)
	return err
}

// Test probes every route and returns results sorted by preference.
func (c *Client) Test(ctx context.Context) []Result {
	res := make([]Result, len(c.routes))
	var wg sync.WaitGroup
	for i, r := range c.routes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rtt, err := c.probe(ctx, r)
			res[i] = Result{Name: r.ep.link.Name, Addr: r.ep.addr, Mode: r.Mode, RTT: rtt, Err: err}
		}()
	}
	wg.Wait()
	return res
}

func score(r *Route) time.Duration {
	if r.Mode == protocol.ModeSplit {
		return r.RTT*3/2 + 50*time.Millisecond
	}
	return r.RTT
}

func (c *Client) selectRoute(ctx context.Context) (*Route, error) {
	type cand struct {
		r   *Route
		rtt time.Duration
	}
	var (
		mu    sync.Mutex
		ok    []cand
		wg    sync.WaitGroup
		first error
	)
	for _, r := range c.routes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rtt, err := c.probe(ctx, r)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				c.log.Debug("route failed", "route", r.ep.String(), "mode", r.Mode, "error", err)
				if first == nil {
					first = err
				}
				return
			}
			ok = append(ok, cand{r, rtt})
		}()
	}
	wg.Wait()
	if len(ok) == 0 {
		if first == nil {
			first = errNoEndpoint
		}
		return nil, first
	}
	for _, x := range ok {
		x.r.RTT = x.rtt
	}
	sort.Slice(ok, func(i, j int) bool { return score(ok[i].r) < score(ok[j].r) })
	best := ok[0].r
	c.mu.Lock()
	c.active = best
	c.fails = nil
	c.mu.Unlock()
	c.log.Info("route selected", "server", best.ep.String(), "mode", best.Mode, "rtt", best.RTT)
	return best, nil
}

// Reselect re-tests routes in the background (e.g. after a network change).
func (c *Client) Reselect() {
	if c.closed.Load() || !c.selecting.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer c.selecting.Store(false)
		c.mu.RLock()
		cur := c.active
		c.mu.RUnlock()
		if cur != nil {
			cur.ep.reset()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Duration(tun().ProbeTimeoutSec)*time.Second)
		defer cancel()
		if _, err := c.selectRoute(ctx); err != nil {
			c.log.Warn("no working route", "error", err)
		}
	}()
}

// Active returns the current route, or nil.
func (c *Client) Active() *Route {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.active
}

// Traffic returns bytes sent and received through tunnels.
func (c *Client) Traffic() (up, down int64) { return c.stats.up.Load(), c.stats.down.Load() }

func (c *Client) Close() {
	c.closed.Store(true)
	for _, r := range c.routes {
		r.ep.close()
	}
}

func (c *Client) report(r *Route, err error) {
	if err == nil || c.closed.Load() {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if c.active != r {
		c.mu.Unlock()
		return
	}
	c.fails = append(c.fails, now)
	for len(c.fails) > 0 && now.Sub(c.fails[0]) > failWindow {
		c.fails = c.fails[1:]
	}
	n := len(c.fails)
	c.mu.Unlock()
	c.log.Debug("tunnel failed", "error", err, "recent_failures", n)
	r.ep.reset()
	if n >= tun().FailLimit {
		c.Reselect()
	}
}

func (c *Client) open(ctx context.Context, r *Route, h *protocol.Header, remote net.Addr) (*tunnelConn, error) {
	hdr, err := h.Marshal()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	var (
		up    io.WriteCloser
		bodyc <-chan bodyResult
	)
	if r.Mode == protocol.ModeSplit {
		up, bodyc = r.ep.openSplit(ctx)
	} else {
		up, bodyc = r.ep.openStream(ctx)
	}
	conn := newTunnelConn(ctx, cancel, up, bodyc, &c.stats, remote, func(err error) { c.report(r, err) })
	if err := conn.w.WriteChunk(hdr); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Client) route() (*Route, error) {
	if c.closed.Load() {
		return nil, errClosed
	}
	if r := c.Active(); r != nil {
		return r, nil
	}
	return nil, errNoEndpoint
}

// DialTCP opens a TCP connection to addr ("host:port") through the tunnel.
// It returns immediately; the request travels with the first data.
func (c *Client) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	r, err := c.route()
	if err != nil {
		return nil, err
	}
	remote, _ := net.ResolveTCPAddr("tcp", addr)
	var ra net.Addr = remote
	if remote == nil {
		ra = &net.TCPAddr{}
	}
	// The tunnel outlives the dial context, so it gets its own.
	return c.open(context.WithoutCancel(ctx), r, &protocol.Header{Cmd: protocol.CmdTCP, Addr: addr}, ra)
}

// DialUDP opens a UDP association; each WriteTo carries its own target.
func (c *Client) DialUDP(ctx context.Context) (net.PacketConn, error) {
	r, err := c.route()
	if err != nil {
		return nil, err
	}
	conn, err := c.open(context.WithoutCancel(ctx), r, &protocol.Header{Cmd: protocol.CmdUDP}, &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	return &packetConn{tunnelConn: conn}, nil
}

// probe checks that a route can carry probeSize bytes (fresh connection,
// catches size-based freezing) and then measures a round trip on the warm
// connection.
func (c *Client) probe(ctx context.Context, r *Route) (time.Duration, error) {
	if _, err := c.probeOnce(ctx, r, uint32(tun().ProbeKB)<<10); err != nil {
		return 0, err
	}
	return c.probeOnce(ctx, r, 0)
}

func (c *Client) probeOnce(ctx context.Context, r *Route, n uint32) (time.Duration, error) {
	probeTimeout := time.Duration(tun().ProbeTimeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	start := time.Now()
	conn, err := c.open(ctx, r, &protocol.Header{Cmd: protocol.CmdProbe, N: n}, &net.TCPAddr{})
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	conn.rdl.set(time.Now().Add(probeTimeout))
	for {
		_, err := conn.readChunk()
		if err == io.EOF {
			return time.Since(start), nil
		}
		if err != nil {
			if ctx.Err() != nil {
				return 0, errors.New("timeout")
			}
			return 0, err
		}
	}
}
