//go:build darwin

package mobile

import (
	"encoding/binary"
	"io"
	"os"
	"runtime/debug"
	"sync"

	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func init() {
	// A Network Extension is killed above ~50 MB; keep the Go heap well below.
	debug.SetMemoryLimit(30 << 20)
	debug.SetGCPercent(50)
}

// utun prefixes every packet with a 4-byte address family (AF_INET or
// AF_INET6, big-endian). utunRW strips it on read and adds it on write.
type utunRW struct {
	f    *os.File
	rmu  sync.Mutex
	rbuf []byte
	wmu  sync.Mutex
	wbuf []byte
}

func (u *utunRW) Read(p []byte) (int, error) {
	u.rmu.Lock()
	defer u.rmu.Unlock()
	if cap(u.rbuf) < len(p)+4 {
		u.rbuf = make([]byte, len(p)+4)
	}
	n, err := u.f.Read(u.rbuf[:len(p)+4])
	if n <= 4 {
		return 0, err
	}
	return copy(p, u.rbuf[4:n]), err
}

func (u *utunRW) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	u.wmu.Lock()
	defer u.wmu.Unlock()
	af := uint32(unix.AF_INET)
	if p[0]>>4 == 6 {
		af = unix.AF_INET6
	}
	u.wbuf = binary.BigEndian.AppendUint32(u.wbuf[:0], af)
	u.wbuf = append(u.wbuf, p...)
	if _, err := u.f.Write(u.wbuf); err != nil {
		return 0, err
	}
	return len(p), nil
}

// openTUN wraps the utun descriptor of an iOS/macOS packet tunnel.
func openTUN(fd, mtu int) (stack.LinkEndpoint, io.Closer, error) {
	f := os.NewFile(uintptr(fd), "utun")
	ep, err := iobased.New(&utunRW{f: f}, uint32(mtu), 0)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return ep, f, nil
}

// TunnelFD finds the utun descriptor of the running packet tunnel
// (NEPacketTunnelProvider does not expose it). Returns -1 if not found.
func TunnelFD() int {
	info := &unix.CtlInfo{}
	for i, c := range "com.apple.net.utun_control" {
		info.Name[i] = byte(c)
	}
	for fd := 0; fd < 1024; fd++ {
		sa, err := unix.Getpeername(fd)
		if err != nil {
			continue
		}
		ctl, ok := sa.(*unix.SockaddrCtl)
		if !ok {
			continue
		}
		if info.Id == 0 {
			if err := unix.IoctlCtlInfo(fd, info); err != nil {
				continue
			}
		}
		if ctl.ID == info.Id {
			return fd
		}
	}
	return -1
}
