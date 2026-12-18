package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
)

// Chunk framing used in both directions of every tunnel request body:
//
//	data_len[2] | pad_len[2] | data | pad
//
// A chunk with data_len == 0 is pure padding and is skipped by the reader.
// The first padChunks chunks of each direction are padded to random sizes
// so the inner TLS handshake does not show its typical record sizes.
const MaxChunk = 16 * 1024

// Padding of the first chunks: how many, and the size range. Changed by the
// client settings through SetPadding; defaults match the server.
var padChunks, padMin, padMax atomic.Int32

func init() { SetPadding(8, 200, 1300) }

// chunkMax is the largest data part of one chunk this side writes (at most MaxChunk).
var chunkMax atomic.Int32

func init() { chunkMax.Store(MaxChunk) }

// SetChunk limits how much data one written chunk carries; smaller chunks
// help on networks that drop or stall large bursts.
func SetChunk(bytes int) { chunkMax.Store(int32(max(512, min(bytes, MaxChunk)))) }

func SetPadding(chunks, min, max int) {
	padChunks.Store(int32(chunks))
	padMin.Store(int32(min))
	padMax.Store(int32(max))
}

const Version = 2

// Commands in the request header.
const (
	CmdTCP   = 1
	CmdUDP   = 2
	CmdProbe = 3 // server answers with N bytes of padding, used by auto mode
)

// Status codes in the first response chunk.
const (
	StatusOK         = 0
	StatusDialFailed = 1
	StatusForbidden  = 2
)

const (
	atypIPv4   = 1
	atypDomain = 3
	atypIPv6   = 4
)

var padPool = sync.Pool{New: func() any { b := make([]byte, 4+MaxChunk+1500); return &b }}

// Writer writes padded chunks. It is safe for concurrent use.
type Writer struct {
	mu      sync.Mutex
	w       io.Writer
	flush   func()
	padLeft int
}

func NewWriter(w io.Writer, flush func()) *Writer {
	return &Writer{w: w, flush: flush, padLeft: int(padChunks.Load())}
}

func (w *Writer) padFor(n int) int {
	if w.padLeft <= 0 {
		return 0
	}
	w.padLeft--
	if lo, hi := int(padMin.Load()), int(padMax.Load()); n < hi {
		target := lo + mrand.IntN(hi-lo)
		if target > n {
			return target - n
		}
	}
	return mrand.IntN(256)
}

// WriteChunk sends data as one or more chunks.
func (w *Writer) WriteChunk(data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for first := true; first || len(data) > 0; first = false {
		n := min(len(data), int(chunkMax.Load()))
		if err := w.write(data[:n], w.padFor(n)); err != nil {
			return err
		}
		data = data[n:]
	}
	if w.flush != nil {
		w.flush()
	}
	return nil
}

// WritePadding sends a padding-only chunk (keepalive / shaping).
func (w *Writer) WritePadding(n int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for n > 0 {
		p := min(n, MaxChunk)
		if err := w.write(nil, p); err != nil {
			return err
		}
		n -= p
	}
	if w.flush != nil {
		w.flush()
	}
	return nil
}

func (w *Writer) write(data []byte, pad int) error {
	bp := padPool.Get().(*[]byte)
	defer padPool.Put(bp)
	buf := (*bp)[:4+len(data)+pad]
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(data)))
	binary.BigEndian.PutUint16(buf[2:4], uint16(pad))
	copy(buf[4:], data)
	if pad > 0 {
		rand.Read(buf[4+len(data):])
	}
	_, err := w.w.Write(buf)
	return err
}

// Reader reads chunks written by Writer.
type Reader struct {
	r   io.Reader
	hdr [4]byte
	buf []byte
}

func NewReader(r io.Reader) *Reader { return &Reader{r: r} }

// ReadChunk returns the next non-empty chunk payload. The returned slice is
// valid until the next call.
func (r *Reader) ReadChunk() ([]byte, error) {
	for {
		if _, err := io.ReadFull(r.r, r.hdr[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(r.hdr[0:2]))
		pad := int(binary.BigEndian.Uint16(r.hdr[2:4]))
		if cap(r.buf) < n+pad {
			r.buf = make([]byte, n+pad)
		}
		b := r.buf[:n+pad]
		if _, err := io.ReadFull(r.r, b); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if n > 0 {
			return b[:n], nil
		}
	}
}

// Header is the first chunk of every client request.
type Header struct {
	Cmd  byte
	Addr string // host:port target (CmdTCP), ignored for UDP
	N    uint32 // probe size (CmdProbe)
}

func (h *Header) Marshal() ([]byte, error) {
	b := []byte{Version, h.Cmd}
	switch h.Cmd {
	case CmdTCP:
		return AppendAddr(b, h.Addr)
	case CmdProbe:
		return binary.BigEndian.AppendUint32(b, h.N), nil
	}
	return b, nil
}

func ParseHeader(b []byte) (*Header, error) {
	if len(b) < 2 || b[0] != Version {
		return nil, errors.New("bad header version")
	}
	h := &Header{Cmd: b[1]}
	switch h.Cmd {
	case CmdTCP:
		addr, _, err := ReadAddr(b[2:])
		if err != nil {
			return nil, err
		}
		h.Addr = addr
	case CmdUDP:
	case CmdProbe:
		if len(b) < 6 {
			return nil, errors.New("short probe header")
		}
		h.N = binary.BigEndian.Uint32(b[2:6])
	default:
		return nil, fmt.Errorf("unknown command %d", h.Cmd)
	}
	return h, nil
}

// AppendAddr encodes host:port as atyp | addr | port.
func AppendAddr(b []byte, hostport string) ([]byte, error) {
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(ps, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("bad port %q", ps)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			b = append(b, atypIPv4)
			b = append(b, ip4...)
		} else {
			b = append(b, atypIPv6)
			b = append(b, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("bad host %q", host)
		}
		b = append(b, atypDomain, byte(len(host)))
		b = append(b, host...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port)), nil
}

// ReadAddr decodes an address and returns it with the remaining bytes.
func ReadAddr(b []byte) (string, []byte, error) {
	if len(b) < 1 {
		return "", nil, errors.New("short address")
	}
	var host string
	switch b[0] {
	case atypIPv4:
		if len(b) < 1+4+2 {
			return "", nil, errors.New("short ipv4 address")
		}
		host = net.IP(b[1:5]).String()
		b = b[5:]
	case atypIPv6:
		if len(b) < 1+16+2 {
			return "", nil, errors.New("short ipv6 address")
		}
		host = net.IP(b[1:17]).String()
		b = b[17:]
	case atypDomain:
		if len(b) < 2 || len(b) < 2+int(b[1])+2 {
			return "", nil, errors.New("short domain address")
		}
		host = string(b[2 : 2+int(b[1])])
		b = b[2+int(b[1]):]
	default:
		return "", nil, fmt.Errorf("bad address type %d", b[0])
	}
	port := binary.BigEndian.Uint16(b[:2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), b[2:], nil
}
