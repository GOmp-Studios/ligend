package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// Token layout (36 bytes, sent base64url in the request path):
//
//	uid[8] | unix_ts[4] | nonce[8] | mac[16]
//
// uid   = SHA256("ligend2/uid" || key)[:8]   — lets the server find the key
// mac   = HMAC-SHA256(key, "ligend2/auth" || uid || ts || nonce)[:16]
// nonce doubles as the session id in split mode.
const (
	tokenRaw  = 36
	TokenLen  = 48 // base64url length
	MaxSkew   = 120 * time.Second
	replayTTL = 2*MaxSkew + 10*time.Second
)

type UID [8]byte

type Token struct {
	UID   UID
	TS    uint32
	Nonce [8]byte
	MAC   [16]byte
}

func UserID(key []byte) UID {
	h := sha256.New()
	h.Write([]byte("ligend2/uid"))
	h.Write(key)
	var u UID
	copy(u[:], h.Sum(nil))
	return u
}

func (t *Token) mac(key []byte) [16]byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("ligend2/auth"))
	var b [20]byte
	copy(b[:8], t.UID[:])
	binary.BigEndian.PutUint32(b[8:12], t.TS)
	copy(b[12:], t.Nonce[:])
	m.Write(b[:])
	var out [16]byte
	copy(out[:], m.Sum(nil))
	return out
}

// NewToken creates a fresh token for key at time now.
func NewToken(key []byte, now time.Time) *Token {
	t := &Token{UID: UserID(key), TS: uint32(now.Unix())}
	rand.Read(t.Nonce[:])
	t.MAC = t.mac(key)
	return t
}

func (t *Token) String() string {
	var b [tokenRaw]byte
	copy(b[0:8], t.UID[:])
	binary.BigEndian.PutUint32(b[8:12], t.TS)
	copy(b[12:20], t.Nonce[:])
	copy(b[20:36], t.MAC[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func ParseToken(s string) (*Token, error) {
	if len(s) != TokenLen {
		return nil, errors.New("bad token length")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != tokenRaw {
		return nil, errors.New("bad token encoding")
	}
	t := &Token{TS: binary.BigEndian.Uint32(b[8:12])}
	copy(t.UID[:], b[0:8])
	copy(t.Nonce[:], b[12:20])
	copy(t.MAC[:], b[20:36])
	return t, nil
}

// Verify checks the MAC in constant time.
func (t *Token) Verify(key []byte) bool {
	want := t.mac(key)
	return hmac.Equal(want[:], t.MAC[:])
}

// Fresh reports whether the timestamp is within MaxSkew of now.
func (t *Token) Fresh(now time.Time) bool {
	d := now.Sub(time.Unix(int64(t.TS), 0))
	return d < MaxSkew && d > -MaxSkew
}

// ReplayCache remembers nonces of accepted tokens for the freshness window.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[[8]byte]time.Time
	last time.Time
}

func NewReplayCache() *ReplayCache {
	return &ReplayCache{seen: make(map[[8]byte]time.Time)}
}

// Check records nonce and returns false if it was already seen.
func (c *ReplayCache) Check(nonce [8]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.last) > 30*time.Second {
		for n, exp := range c.seen {
			if now.After(exp) {
				delete(c.seen, n)
			}
		}
		c.last = now
	}
	if exp, ok := c.seen[nonce]; ok && now.Before(exp) {
		return false
	}
	c.seen[nonce] = now.Add(replayTTL)
	return true
}
