//go:build !linux && !darwin

package mobile

import (
	"errors"
	"io"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func openTUN(fd, mtu int) (stack.LinkEndpoint, io.Closer, error) {
	return nil, nil, errors.New("TUN is not supported on this platform")
}

// TunnelFD is only meaningful on iOS/macOS.
func TunnelFD() int { return -1 }
