package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"github.com/ZakharKutikov/ligend/ligend2/protocol"
)

var helloIDs = map[string]utls.ClientHelloID{
	"chrome":  utls.HelloChrome_Auto,
	"firefox": utls.HelloFirefox_Auto,
	"safari":  utls.HelloSafari_Auto,
	"ios":     utls.HelloIOS_Auto,
	"edge":    utls.HelloEdge_Auto,
	"random":  utls.HelloRandomizedALPN,
}

func userAgent() string {
	if runtime.GOOS == "android" {
		return "Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36"
	}
	return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
}

// endpoint is one (link, address) pair with its own HTTP/2 connections.
// The underlying connection is rotated every 8-20 minutes like a browser
// that reopens a site; streams in flight finish on the old connection.
type endpoint struct {
	link *protocol.Link
	addr string
	dial DialFunc

	mu   sync.Mutex
	tr   *http2.Transport
	born time.Time
	life time.Duration
}

// DialFunc opens the raw TCP connection to a server.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func newEndpoint(l *protocol.Link, addr string, dial DialFunc) *endpoint {
	return &endpoint{link: l, addr: addr, dial: dial}
}

func (e *endpoint) String() string {
	return fmt.Sprintf("%s (%s)", e.link.Name, e.addr)
}

func (e *endpoint) transport() *http2.Transport {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tr != nil && time.Since(e.born) < e.life {
		return e.tr
	}
	if old := e.tr; old != nil {
		time.AfterFunc(5*time.Minute, old.CloseIdleConnections)
	}
	t := tun()
	e.tr = &http2.Transport{
		DialTLSContext:     e.dialTLS,
		DisableCompression: true,
		ReadIdleTimeout:    time.Duration(t.PingIdleSec) * time.Second,
		PingTimeout:        time.Duration(t.PingTimeoutSec) * time.Second,
		WriteByteTimeout:   time.Duration(t.WriteTimeoutSec) * time.Second,
	}
	e.born = time.Now()
	e.life = time.Duration(t.LifeMinMin+mrand.IntN(t.LifeMaxMin-t.LifeMinMin+1)) * time.Minute
	return e.tr
}

// reset drops the current connection so the next request opens a new one.
func (e *endpoint) reset() {
	e.mu.Lock()
	old := e.tr
	e.tr = nil
	e.mu.Unlock()
	if old != nil {
		old.CloseIdleConnections()
	}
}

func (e *endpoint) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tr != nil {
		e.tr.CloseIdleConnections()
		e.tr = nil
	}
}

func (e *endpoint) dialTLS(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(tun().DialTimeoutSec)*time.Second)
	defer cancel()
	raw, err := e.dial(ctx, "tcp", e.addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	fp := e.link.Fingerprint
	if f := tun().Fingerprint; f != "" {
		fp = f
	}
	id, ok := helloIDs[fp]
	if !ok {
		id = utls.HelloChrome_Auto
	}
	uc := utls.UClient(raw, &utls.Config{
		ServerName:         e.link.SNI,
		InsecureSkipVerify: e.link.Insecure,
		NextProtos:         []string{"h2", "http/1.1"},
	}, id)
	if err := uc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	if p := uc.ConnectionState().NegotiatedProtocol; p != "h2" {
		uc.Close()
		return nil, fmt.Errorf("server did not negotiate h2 (got %q)", p)
	}
	return uc, nil
}

func (e *endpoint) url(token string, extra string) string {
	return "https://" + e.link.Host + e.link.Path + "/" + token + extra
}

func (e *endpoint) newRequest(ctx context.Context, method, url string, body io.Reader) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, method, url, body)
	req.Host = e.link.Host
	h := req.Header
	h.Set("User-Agent", userAgent())
	h.Set("Accept", "*/*")
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Referer", "https://"+e.link.Host+"/")
	if method == http.MethodPost {
		h.Set("Content-Type", "application/octet-stream")
	}
	return req
}

func (e *endpoint) roundTrip(req *http.Request) (*http.Response, error) {
	tr := e.transport()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		resp.Body.Close()
		return nil, fmt.Errorf("server answered %s", resp.Status)
	}
	return resp, nil
}

// openStream starts a full-duplex POST. The returned writer feeds the
// request body; body delivers the response once headers arrive.
func (e *endpoint) openStream(ctx context.Context) (io.WriteCloser, <-chan bodyResult) {
	pr, pw := io.Pipe()
	tok := protocol.NewToken(e.link.Key, time.Now())
	req := e.newRequest(ctx, http.MethodPost, e.url(tok.String(), ""), pr)
	ch := make(chan bodyResult, 1)
	go func() {
		resp, err := e.roundTrip(req)
		if err != nil {
			pr.CloseWithError(err)
			ch <- bodyResult{err: err}
			return
		}
		ch <- bodyResult{body: resp.Body}
	}()
	return pw, ch
}

type bodyResult struct {
	body io.ReadCloser
	err  error
}

// openSplit starts a GET download and returns an uploader for POSTs.
func (e *endpoint) openSplit(ctx context.Context) (io.WriteCloser, <-chan bodyResult) {
	tok := protocol.NewToken(e.link.Key, time.Now()).String()
	ch := make(chan bodyResult, 1)
	go func() {
		resp, err := e.roundTrip(e.newRequest(ctx, http.MethodGet, e.url(tok, ""), nil))
		if err != nil {
			ch <- bodyResult{err: err}
			return
		}
		ch <- bodyResult{body: resp.Body}
	}()
	up := newUploader(ctx, e, tok)
	return up, ch
}

// uploader turns writes into ordered POST /path/TOKEN/SEQ requests.
type uploader struct {
	ctx  context.Context
	e    *endpoint
	tok  string
	mu   sync.Mutex
	cond *sync.Cond
	buf  []byte
	err  error
	done bool

	max      int // bytes per upload POST
	inflight int // simultaneous POSTs
}

func newUploader(ctx context.Context, e *endpoint, tok string) *uploader {
	t := tun()
	u := &uploader{ctx: ctx, e: e, tok: tok, max: t.UploadKB << 10, inflight: t.UploadParallel}
	u.cond = sync.NewCond(&u.mu)
	context.AfterFunc(ctx, func() { u.fail(ctx.Err()) })
	go u.loop()
	return u
}

func (u *uploader) Write(p []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for len(u.buf) >= 2*u.max && u.err == nil && !u.done {
		u.cond.Wait()
	}
	if u.err != nil {
		return 0, u.err
	}
	if u.done {
		return 0, io.ErrClosedPipe
	}
	u.buf = append(u.buf, p...)
	u.cond.Broadcast()
	return len(p), nil
}

func (u *uploader) Close() error {
	u.mu.Lock()
	u.done = true
	u.cond.Broadcast()
	u.mu.Unlock()
	return nil
}

func (u *uploader) fail(err error) {
	if err == nil {
		err = io.ErrClosedPipe
	}
	u.mu.Lock()
	if u.err == nil {
		u.err = err
	}
	u.cond.Broadcast()
	u.mu.Unlock()
}

func (u *uploader) loop() {
	sem := make(chan struct{}, u.inflight)
	for seq := uint64(0); ; seq++ {
		u.mu.Lock()
		for len(u.buf) == 0 && u.err == nil && !u.done {
			u.cond.Wait()
		}
		if u.err != nil || len(u.buf) == 0 {
			u.mu.Unlock()
			return
		}
		n := min(len(u.buf), u.max)
		chunk := make([]byte, n)
		copy(chunk, u.buf)
		u.buf = u.buf[n:]
		if len(u.buf) == 0 {
			u.buf = nil
		}
		u.cond.Broadcast()
		u.mu.Unlock()

		select {
		case sem <- struct{}{}:
		case <-u.ctx.Done():
			return
		}
		go func(seq uint64, b []byte) {
			defer func() { <-sem }()
			req := u.e.newRequest(u.ctx, http.MethodPost, u.e.url(u.tok, fmt.Sprintf("/%d", seq)), bytes.NewReader(b))
			resp, err := u.e.roundTrip(req)
			if err != nil {
				u.fail(err)
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}(seq, chunk)
	}
}

var errNoEndpoint = errors.New("no working server")
