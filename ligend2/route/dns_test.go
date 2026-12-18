package route

import (
	"net"
	"testing"
)

type fakePC struct {
	net.PacketConn
	wrote net.Addr
	from  net.Addr
}

func (f *fakePC) WriteTo(b []byte, a net.Addr) (int, error) { f.wrote = a; return len(b), nil }
func (f *fakePC) ReadFrom(b []byte) (int, net.Addr, error)  { return 1, f.from, nil }

func TestDNSGuard(t *testing.T) {
	g := NewDNSGuard([]string{"bad", "9.9.9.9"})
	isp := &net.UDPAddr{IP: net.ParseIP("78.29.1.13"), Port: 53}
	f := &fakePC{from: &net.UDPAddr{IP: net.ParseIP("9.9.9.9"), Port: 53}}
	pc := g.UDP(f)
	pc.WriteTo([]byte("q"), isp)
	if f.wrote.String() != "9.9.9.9:53" {
		t.Fatalf("query went to %v", f.wrote)
	}
	if _, from, _ := pc.ReadFrom(make([]byte, 8)); from.String() != isp.String() {
		t.Fatalf("answer came from %v", from)
	}
	pc.WriteTo([]byte("x"), &net.UDPAddr{IP: net.ParseIP("1.2.3.4"), Port: 443})
	if f.wrote.String() != "1.2.3.4:443" {
		t.Fatal("non-DNS traffic must pass unchanged")
	}
	if g.TCP("78.29.1.13:53") != "9.9.9.9:53" || g.TCP("example.com:443") != "example.com:443" {
		t.Fatal("TCP rewrite")
	}
}
