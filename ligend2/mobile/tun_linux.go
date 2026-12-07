//go:build linux

package mobile

import (
	"io"
	"strconv"

	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// openTUN wraps the Android VpnService descriptor.
func openTUN(fd, mtu int) (stack.LinkEndpoint, io.Closer, error) {
	dev, err := fdbased.Open(strconv.Itoa(fd), uint32(mtu), 0)
	if err != nil {
		return nil, nil, err
	}
	return dev, closerFunc(dev.Close), nil
}

// TunnelFD is only meaningful on iOS/macOS.
func TunnelFD() int { return -1 }
