package client

import (
	"sync/atomic"
	"time"

	"github.com/ZakharKutikov/ligend/ligend2/protocol"
)

// Tuning holds the protocol knobs a user may change. Every field has a safe
// range (see Clean), so a bad value from a config file cannot break the client.
type Tuning struct {
	Fingerprint string `json:"fingerprint"` // TLS fingerprint; "" = as in the link
	Mode        string `json:"mode"`        // auto | stream | split; "" = as in the link

	LifeMinMin int `json:"life_min"` // minutes a TLS connection lives before a new one is opened
	LifeMaxMin int `json:"life_max"`

	PingIdleSec     int `json:"ping_idle"`     // silence before an HTTP/2 liveness ping
	PingTimeoutSec  int `json:"ping_timeout"`  // wait for the ping answer before reconnecting
	DialTimeoutSec  int `json:"dial_timeout"`  // TCP + TLS handshake
	UploadKB        int `json:"upload_kb"`     // split mode: size of one upload POST
	UploadParallel  int `json:"upload_par"`    // split mode: simultaneous uploads
	ProbeKB         int `json:"probe_kb"`      // auto mode: size of the throughput probe
	ProbeTimeoutSec int `json:"probe_timeout"` // auto mode
	FailLimit       int `json:"fail_limit"`    // errors in 30 s before routes are re-tested

	ChunkKB         int `json:"chunk_kb"`      // data per written chunk, 1..16 KB (smaller = gentler on bad networks)
	WriteTimeoutSec int `json:"write_timeout"` // a write stuck this long drops the connection
	TCPKeepAliveSec int `json:"keepalive"`     // TCP keep-alive of direct (not tunnelled) connections

	PadChunks int `json:"pad_chunks"` // first N chunks of each direction are padded
	PadMin    int `json:"pad_min"`    // padded chunk size range, bytes
	PadMax    int `json:"pad_max"`
}

func DefaultTuning() Tuning {
	return Tuning{
		LifeMinMin: 8, LifeMaxMin: 20,
		PingIdleSec: 20, PingTimeoutSec: 8, DialTimeoutSec: 8,
		UploadKB: 1024, UploadParallel: 6,
		ProbeKB: 32, ProbeTimeoutSec: 8, FailLimit: 3,
		ChunkKB: 16, WriteTimeoutSec: 20, TCPKeepAliveSec: 30,
		PadChunks: 8, PadMin: 200, PadMax: 1300,
	}
}

func clamp(v, lo, hi int) int { return max(lo, min(hi, v)) }

// Clean returns t with every value inside its allowed range.
func (t Tuning) Clean() Tuning {
	if _, ok := helloIDs[t.Fingerprint]; !ok {
		t.Fingerprint = ""
	}
	switch t.Mode {
	case protocol.ModeAuto, protocol.ModeStream, protocol.ModeSplit:
	default:
		t.Mode = ""
	}
	d := DefaultTuning()
	pick := func(v, def int) int {
		if v == 0 {
			return def
		}
		return v
	}
	t.LifeMinMin = clamp(pick(t.LifeMinMin, d.LifeMinMin), 1, 120)
	t.LifeMaxMin = clamp(pick(t.LifeMaxMin, d.LifeMaxMin), t.LifeMinMin, 180)
	t.PingIdleSec = clamp(pick(t.PingIdleSec, d.PingIdleSec), 5, 120)
	t.PingTimeoutSec = clamp(pick(t.PingTimeoutSec, d.PingTimeoutSec), 3, 60)
	t.DialTimeoutSec = clamp(pick(t.DialTimeoutSec, d.DialTimeoutSec), 3, 30)
	t.UploadKB = clamp(pick(t.UploadKB, d.UploadKB), 64, 2048)
	t.UploadParallel = clamp(pick(t.UploadParallel, d.UploadParallel), 1, 8)
	t.ProbeKB = clamp(pick(t.ProbeKB, d.ProbeKB), 4, 256)
	t.ProbeTimeoutSec = clamp(pick(t.ProbeTimeoutSec, d.ProbeTimeoutSec), 3, 30)
	t.FailLimit = clamp(pick(t.FailLimit, d.FailLimit), 1, 10)
	t.ChunkKB = clamp(pick(t.ChunkKB, d.ChunkKB), 1, 16)
	t.WriteTimeoutSec = clamp(pick(t.WriteTimeoutSec, d.WriteTimeoutSec), 5, 120)
	t.TCPKeepAliveSec = clamp(pick(t.TCPKeepAliveSec, d.TCPKeepAliveSec), 5, 300)
	t.PadChunks = clamp(t.PadChunks, 0, 64) // 0 is a valid choice: no padding
	t.PadMin = clamp(t.PadMin, 0, 1400)
	t.PadMax = clamp(t.PadMax, t.PadMin+1, 3000)
	return t
}

var tuning atomic.Pointer[Tuning]

// SetTuning applies settings to every client created afterwards.
func SetTuning(t Tuning) {
	t = t.Clean()
	tuning.Store(&t)
	protocol.SetPadding(t.PadChunks, t.PadMin, t.PadMax)
	protocol.SetChunk(t.ChunkKB << 10)
}

// KeepAlive is the TCP keep-alive period of direct connections.
func KeepAlive() time.Duration { return time.Duration(tun().TCPKeepAliveSec) * time.Second }

func tun() Tuning {
	if p := tuning.Load(); p != nil {
		return *p
	}
	return DefaultTuning()
}
