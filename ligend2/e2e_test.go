package ligend_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ZakharKutikov/ligend/ligend2/client"
	"github.com/ZakharKutikov/ligend/ligend2/protocol"
	"github.com/ZakharKutikov/ligend/ligend2/server"
	"github.com/ZakharKutikov/ligend/ligend2/store"
)

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type env struct {
	st   *store.Store
	port int
	link *protocol.Link
}

func setup(t *testing.T) *env {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	port := freePort(t)
	for k, v := range map[string]string{
		store.KeyDomain: "localhost", store.KeyPort: strconv.Itoa(port), store.KeyHTTPPort: "0",
		store.KeyPath: "/api/v2/sync", store.KeySubPath: "/s/abc", store.KeyAllowLocal: "1",
	} {
		st.Set(k, v)
	}
	c := &store.Client{Name: "test", Enabled: true}
	if err := st.AddClient(c); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	srv, err := server.New(st, dir, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Run(ctx)
	time.Sleep(200 * time.Millisecond)

	links := server.BuildLinks(st.All(), c)
	link, err := protocol.ParseLink(links[0])
	if err != nil {
		t.Fatal(err)
	}
	link.Addr = "127.0.0.1:" + strconv.Itoa(port)
	link.Insecure = true
	return &env{st: st, port: port, link: link}
}

func echoTCP(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return l.Addr().String()
}

func echoUDP(t *testing.T) *net.UDPAddr {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pc.WriteToUDP(buf[:n], a)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func TestTunnel(t *testing.T) {
	e := setup(t)
	tcpAddr := echoTCP(t)
	udpAddr := echoUDP(t)

	for _, mode := range []string{protocol.ModeStream, protocol.ModeSplit} {
		t.Run(mode, func(t *testing.T) {
			l := *e.link
			l.Mode = mode
			c, err := client.New([]*protocol.Link{&l}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := c.Start(ctx); err != nil {
				t.Fatal("start:", err)
			}

			conn, err := c.DialTCP(ctx, tcpAddr)
			if err != nil {
				t.Fatal(err)
			}
			payload := make([]byte, 3<<20)
			rand.Read(payload)
			go conn.Write(payload)
			got := make([]byte, len(payload))
			conn.SetReadDeadline(time.Now().Add(15 * time.Second))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatal("tcp read:", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("tcp payload mismatch")
			}
			conn.Close()

			pc, err := c.DialUDP(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			for i := 0; i < 5; i++ {
				msg := []byte("ping " + strconv.Itoa(i))
				if _, err := pc.WriteTo(msg, udpAddr); err != nil {
					t.Fatal(err)
				}
				pc.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 100)
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					t.Fatal("udp read:", err)
				}
				if string(buf[:n]) != string(msg) || from.String() != udpAddr.String() {
					t.Fatalf("udp got %q from %v", buf[:n], from)
				}
			}
		})
	}
}

func TestAutoAndCover(t *testing.T) {
	e := setup(t)
	c, err := client.New([]*protocol.Link{e.link}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if r := c.Active(); r == nil || r.Mode != protocol.ModeStream {
		t.Fatalf("auto picked %+v, want stream", r)
	}

	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}}
	base := "https://127.0.0.1:" + strconv.Itoa(e.port)
	get := func(method, path string) (int, string) {
		req, _ := http.NewRequest(method, base+path, strings.NewReader("x"))
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("GET", "/"); code != 200 || !strings.Contains(body, "Field Notes") {
		t.Fatalf("cover site: %d", code)
	}
	code404, body404 := get("GET", "/no-such-page")
	bad := protocol.NewToken(protocol.NewKey(), time.Now()).String()
	for _, p := range []string{"/api/v2/sync/" + bad, "/api/v2/sync/x", "/api/v2/sync/" + bad + "/1"} {
		for _, m := range []string{"GET", "POST"} {
			code, body := get(m, p)
			if m == "GET" && (code != code404 || body != body404) {
				t.Fatalf("%s %s: got %d, unauthenticated tunnel must look like 404", m, p, code)
			}
			if m == "POST" && code != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s: got %d, want 405 like the rest of the site", m, p, code)
			}
		}
	}

	cl, _ := e.st.Clients()
	code, body := get("GET", "/s/abc/"+cl[0].SubToken)
	if code != 200 || len(body) < 20 {
		t.Fatalf("subscription: %d %q", code, body)
	}
}
