// Package protocol implements the Ligend v2 wire format: share links,
// authentication tokens, target addresses and padded chunk framing.
package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const Scheme = "ligend2"

// Transport modes.
const (
	ModeAuto   = "auto"   // probe endpoints and pick the best working mode
	ModeStream = "stream" // one full-duplex HTTP/2 request per connection
	ModeSplit  = "split"  // GET for download + POSTs for upload (CDN friendly)
)

// Link is a parsed ligend2:// share link.
//
//	ligend2://KEY@ADDR:PORT?sni=..&host=..&path=..&mode=..&fp=..&alt=a:443,b:443#Name
type Link struct {
	Key         []byte   // 16-byte client key
	Addr        string   // host:port to connect to
	SNI         string   // TLS server name
	Host        string   // HTTP Host / :authority
	Path        string   // secret tunnel path, starts with "/"
	Mode        string   // auto | stream | split
	Fingerprint string   // chrome | firefox | safari | ios | edge | random
	Alt         []string // extra host:port endpoints, same SNI/Host
	Name        string
	Insecure    bool // skip certificate verification (testing only)
}

// NewKey returns a fresh random client key.
func NewKey() []byte {
	k := make([]byte, 16)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}

func EncodeKey(k []byte) string { return base64.RawURLEncoding.EncodeToString(k) }

func DecodeKey(s string) ([]byte, error) {
	k, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != 16 {
		return nil, fmt.Errorf("invalid key")
	}
	return k, nil
}

// Endpoints returns the primary address followed by the alternatives.
func (l *Link) Endpoints() []string {
	return append([]string{l.Addr}, l.Alt...)
}

func (l *Link) String() string {
	q := url.Values{}
	if l.SNI != "" {
		q.Set("sni", l.SNI)
	}
	if l.Host != "" && l.Host != l.SNI {
		q.Set("host", l.Host)
	}
	q.Set("path", l.Path)
	if l.Mode != "" && l.Mode != ModeAuto {
		q.Set("mode", l.Mode)
	}
	if l.Fingerprint != "" && l.Fingerprint != "chrome" {
		q.Set("fp", l.Fingerprint)
	}
	if len(l.Alt) > 0 {
		q.Set("alt", strings.Join(l.Alt, ","))
	}
	if l.Insecure {
		q.Set("insecure", "1")
	}
	u := url.URL{
		Scheme:   Scheme,
		User:     url.User(EncodeKey(l.Key)),
		Host:     l.Addr,
		RawQuery: q.Encode(),
		Fragment: l.Name,
	}
	return u.String()
}

// ParseLink parses and validates a ligend2:// link, filling defaults.
func ParseLink(s string) (*Link, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("parse link: %w", err)
	}
	if u.Scheme != Scheme {
		return nil, fmt.Errorf("not a %s:// link", Scheme)
	}
	if u.User == nil {
		return nil, fmt.Errorf("link has no key")
	}
	key, err := DecodeKey(u.User.Username())
	if err != nil {
		return nil, err
	}
	q := u.Query()
	l := &Link{
		Key:         key,
		Addr:        withPort(u.Host),
		SNI:         q.Get("sni"),
		Host:        q.Get("host"),
		Path:        q.Get("path"),
		Mode:        q.Get("mode"),
		Fingerprint: q.Get("fp"),
		Name:        u.Fragment,
		Insecure:    q.Get("insecure") == "1",
	}
	if l.Addr == "" {
		return nil, fmt.Errorf("link has no address")
	}
	host, _, _ := net.SplitHostPort(l.Addr)
	if l.SNI == "" {
		if net.ParseIP(host) != nil {
			return nil, fmt.Errorf("sni is required when address is an IP")
		}
		l.SNI = host
	}
	if l.Host == "" {
		l.Host = l.SNI
	}
	if l.Path == "" || l.Path[0] != '/' {
		l.Path = "/" + l.Path
	}
	l.Path = strings.TrimRight(l.Path, "/")
	if l.Path == "" {
		return nil, fmt.Errorf("link has no path")
	}
	switch l.Mode {
	case "":
		l.Mode = ModeAuto
	case ModeAuto, ModeStream, ModeSplit:
	default:
		return nil, fmt.Errorf("unknown mode %q", l.Mode)
	}
	if l.Fingerprint == "" {
		l.Fingerprint = "chrome"
	}
	if alt := q.Get("alt"); alt != "" {
		for _, a := range strings.Split(alt, ",") {
			if a = strings.TrimSpace(a); a != "" {
				l.Alt = append(l.Alt, withPort(a))
			}
		}
	}
	if l.Name == "" {
		l.Name = host
	}
	return l, nil
}

func withPort(hostport string) string {
	if hostport == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(strings.Trim(hostport, "[]"), strconv.Itoa(443))
}
