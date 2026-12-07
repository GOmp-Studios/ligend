// Package profile parses user input into links: single ligend2:// keys,
// several keys separated by whitespace, or a subscription body/URL.
package profile

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ZakharKutikov/ligend/ligend2/protocol"
	"github.com/ZakharKutikov/ligend/ligend2/vless"
)

// Parse accepts links separated by whitespace or a base64 subscription body.
func Parse(text string) ([]*protocol.Link, error) {
	text = strings.TrimSpace(text)
	if !strings.Contains(text, "://") {
		if b, err := decodeB64(text); err == nil {
			text = string(b)
		}
	}
	var out []*protocol.Link
	for _, f := range strings.Fields(text) {
		if strings.HasPrefix(f, protocol.Scheme+"://") {
			l, err := protocol.ParseLink(f)
			if err != nil {
				return nil, err
			}
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no ligend2:// links found")
	}
	return out, nil
}

func decodeB64(s string) ([]byte, error) {
	s = strings.Join(strings.Fields(s), "")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

// IsURL reports whether text looks like a subscription URL.
func IsURL(text string) bool {
	text = strings.TrimSpace(text)
	return strings.HasPrefix(text, "https://") || strings.HasPrefix(text, "http://")
}

// Fetch downloads a subscription and returns its links.
func Fetch(url string) ([]*protocol.Link, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimSpace(url), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Ligend/2")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("subscription answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return Parse(string(body))
}

// Join renders links one per line.
func Join(links []*protocol.Link) string {
	s := make([]string, len(links))
	for i, l := range links {
		s[i] = l.String()
	}
	return strings.Join(s, "\n")
}

// Keys returns every valid key in text, ligend2:// and vless://, normalised.
// Text may be whitespace-separated keys or a base64 subscription body.
func Keys(text string) ([]string, error) {
	text = strings.TrimSpace(text)
	if !strings.Contains(text, "://") {
		if b, err := decodeB64(text); err == nil {
			text = string(b)
		}
	}
	var out []string
	for _, f := range strings.Fields(text) {
		switch {
		case strings.HasPrefix(f, protocol.Scheme+"://"):
			l, err := protocol.ParseLink(f)
			if err != nil {
				return nil, err
			}
			out = append(out, l.String())
		case strings.HasPrefix(f, vless.Scheme+"://"):
			if l, err := vless.Parse(f); err == nil {
				out = append(out, l.Raw)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no ligend2:// or vless:// keys found")
	}
	return out, nil
}

// FetchKeys downloads a subscription and returns its keys.
func FetchKeys(url string) ([]string, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimSpace(url), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Ligend/2")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("subscription answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return Keys(string(body))
}
