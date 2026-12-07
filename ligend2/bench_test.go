package ligend_test

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/ZakharKutikov/ligend/ligend2/client"
	"github.com/ZakharKutikov/ligend/ligend2/protocol"
)

// delayRelay forwards TCP to target and delays every chunk by d in each direction (RTT = 2d).
func delayRelay(t *testing.T, target string, d time.Duration) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	pipe := func(dst, src net.Conn) {
		type chunk struct {
			b  []byte
			at time.Time
		}
		ch := make(chan chunk, 4096)
		go func() {
			for c := range ch {
				time.Sleep(time.Until(c.at))
				if _, err := dst.Write(c.b); err != nil {
					break
				}
			}
			dst.Close()
		}()
		buf := make([]byte, 64<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				ch <- chunk{append([]byte(nil), buf[:n]...), time.Now().Add(d)}
			}
			if err != nil {
				close(ch)
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				s, err := net.Dial("tcp", target)
				if err != nil {
					c.Close()
					return
				}
				go pipe(s, c)
				pipe(c, s)
			}()
		}
	}()
	return l.Addr().String()
}

// sink: reads everything the client uploads; blast: sends N bytes after connect.
func sinkBlast(t *testing.T) (sink, blast string) {
	mk := func(h func(net.Conn)) string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go h(c)
			}
		}()
		return l.Addr().String()
	}
	sink = mk(func(c net.Conn) { io.CopyN(io.Discard, c, upN); done <- time.Now(); c.Close() })
	blast = mk(func(c net.Conn) { io.CopyN(c, zero{}, 64<<20); c.Close() })
	return
}

const upN = 8 << 20

var done = make(chan time.Time, 4)

type zero struct{}

func (zero) Read(p []byte) (int, error) { return len(p), nil }

// LIGEND_BENCH=1 go test -run TestThroughputRTT -v .
func TestThroughputRTT(t *testing.T) {
	if os.Getenv("LIGEND_BENCH") == "" {
		t.Skip("set LIGEND_BENCH=1")
	}
	e := setup(t)
	sink, blast := sinkBlast(t)
	relay := delayRelay(t, "127.0.0.1:"+itoa(e.port), 35*time.Millisecond)
	for _, mode := range []string{os.Getenv("LIGEND_MODE")} {
		l := *e.link
		l.Mode, l.Addr = mode, relay
		c, err := client.New([]*protocol.Link{&l}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		if err := c.Start(ctx); err != nil {
			t.Fatal(mode, err)
		}
		// upload 32 MB
		conn, err := c.DialTCP(ctx, sink)
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		io.CopyN(conn, zero{}, upN)
		var up float64
		select {
		case te := <-done:
			up = float64(upN*8) / te.Sub(t0).Seconds() / 1e6
		case <-ctx.Done():
			t.Fatal(mode, "upload timed out")
		}
		conn.Close()
		// download 64 MB
		conn, err = c.DialTCP(ctx, blast)
		if err != nil {
			t.Fatal(err)
		}
		t0 = time.Now()
		n, _ := io.Copy(io.Discard, conn)
		down := float64(n*8) / time.Since(t0).Seconds() / 1e6
		conn.Close()
		t.Logf("%-6s RTT 70ms: upload %.0f Mbit/s, download %.0f Mbit/s", mode, up, down)
		cancel()
		c.Close()
	}
}

func itoa(i int) string { return net.JoinHostPort("", itoaN(i))[1:] }
func itoaN(i int) string {
	b := []byte{}
	if i == 0 {
		return "0"
	}
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}
