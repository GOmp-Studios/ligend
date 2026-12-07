// Package xray runs xray-core with one vless:// key. Kept apart from package
// vless so that code which only parses keys does not link the whole engine.
package xray

import (
	"bytes"
	"context"
	stdnet "net"
	"sync/atomic"
	"syscall"

	"github.com/ZakharKutikov/ligend/ligend2/vless"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all" // every transport and protocol
	"github.com/xtls/xray-core/transport/internet"
)

// Client runs xray-core with one vless:// key and dials through it.
type Client struct {
	Link     *vless.Link
	inst     *core.Instance
	up, down atomic.Int64
}

// Control, if set before Start, is called on every socket xray opens to the
// server (the app uses it to keep those sockets out of its own tunnel).
type Control func(network, address string, c syscall.RawConn) error

func Start(l *vless.Link, ctl Control) (*Client, error) {
	js, err := l.XrayConfig()
	if err != nil {
		return nil, err
	}
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(js))
	if err != nil {
		return nil, err
	}
	if ctl != nil {
		if err := internet.RegisterDialerController(ctl); err != nil {
			return nil, err
		}
	}
	inst, err := core.New(cfg)
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		return nil, err
	}
	return &Client{Link: l, inst: inst}, nil
}

func (c *Client) Close() error { return c.inst.Close() }

func (c *Client) Traffic() (up, down int64) { return c.up.Load(), c.down.Load() }

type conn struct {
	stdnet.Conn
	c *Client
}

func (x conn) Read(p []byte) (int, error) {
	n, err := x.Conn.Read(p)
	x.c.down.Add(int64(n))
	return n, err
}
func (x conn) Write(p []byte) (int, error) {
	n, err := x.Conn.Write(p)
	x.c.up.Add(int64(n))
	return n, err
}

func (c *Client) DialTCP(ctx context.Context, addr string) (stdnet.Conn, error) {
	d, err := net.ParseDestination("tcp:" + addr)
	if err != nil {
		return nil, err
	}
	cn, err := core.Dial(ctx, c.inst, d)
	if err != nil {
		return nil, err
	}
	return conn{cn, c}, nil
}

func (c *Client) DialUDP(ctx context.Context) (stdnet.PacketConn, error) {
	return core.DialUDP(ctx, c.inst)
}
