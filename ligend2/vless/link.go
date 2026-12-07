// Package vless supports vless:// keys by running xray-core inside the app.
// Parsing and the xray config live here; the engine itself is in client.go.
package vless

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const Scheme = "vless"

// Link is a parsed vless:// key.
type Link struct {
	Raw  string
	Name string
	Host string
	Port int
	q    url.Values
	ID   string

	// ConnectTo, if set, is the IP the app dials instead of Host (resolved before
	// the tunnel starts); SNI and the Host header still use Host.
	ConnectTo string
}

func (l *Link) Addr() string { return net.JoinHostPort(l.Host, strconv.Itoa(l.Port)) }

// Transport is shown in the server list ("tcp", "ws", "xhttp", ...).
func (l *Link) Transport() string { return l.get("type", "tcp") }

func (l *Link) get(k, def string) string {
	if v := l.q.Get(k); v != "" {
		return v
	}
	return def
}

func Parse(raw string) (*Link, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != Scheme {
		return nil, errors.New("not a vless:// key")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
		return nil, errors.New("vless key needs uuid@host:port")
	}
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	return &Link{Raw: raw, Name: name, Host: u.Hostname(), Port: port, ID: u.User.Username(), q: u.Query()}, nil
}

func (l *Link) dialHost() string {
	if l.ConnectTo != "" {
		return l.ConnectTo
	}
	return l.Host
}

func csv(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// XrayConfig builds a JSON config with this key as the only outbound.
func (l *Link) XrayConfig() ([]byte, error) {
	network := l.get("type", "tcp")
	switch network {
	case "splithttp":
		network = "xhttp"
	case "h2":
		network = "http"
	case "tcp", "ws", "grpc", "xhttp", "httpupgrade", "kcp", "http":
	default:
		return nil, fmt.Errorf("transport %q is not supported", network)
	}
	security := l.get("security", "none")
	host := l.get("host", "")
	path := l.get("path", "/")

	ss := map[string]any{"network": network, "security": security}
	switch security {
	case "tls":
		t := map[string]any{"serverName": l.get("sni", l.get("peer", host))}
		if t["serverName"] == "" {
			t["serverName"] = l.Host
		}
		if fp := l.get("fp", ""); fp != "" {
			t["fingerprint"] = fp
		}
		if a := csv(l.get("alpn", "")); len(a) > 0 {
			t["alpn"] = a
		}
		if v := l.get("allowInsecure", l.get("insecure", "")); v == "1" || v == "true" {
			t["allowInsecure"] = true
		}
		ss["tlsSettings"] = t
	case "reality":
		ss["realitySettings"] = map[string]any{
			"serverName": l.get("sni", ""), "fingerprint": l.get("fp", "chrome"),
			"publicKey": l.get("pbk", ""), "shortId": l.get("sid", ""), "spiderX": l.get("spx", ""),
		}
	case "none":
	default:
		return nil, fmt.Errorf("security %q is not supported", security)
	}

	switch network {
	case "ws":
		w := map[string]any{"path": path}
		if host != "" {
			w["headers"] = map[string]string{"Host": host}
		}
		ss["wsSettings"] = w
	case "grpc":
		ss["grpcSettings"] = map[string]any{"serviceName": l.get("serviceName", l.get("path", "")), "multiMode": l.get("mode", "") == "multi", "authority": l.get("authority", "")}
	case "httpupgrade":
		ss["httpupgradeSettings"] = map[string]any{"path": path, "host": host}
	case "xhttp":
		x := map[string]any{"path": path, "host": host, "mode": l.get("mode", "auto")}
		if e := l.get("extra", ""); e != "" {
			var extra any
			if json.Unmarshal([]byte(e), &extra) == nil {
				x["extra"] = extra
			}
		}
		ss["xhttpSettings"] = x
	case "http":
		ss["httpSettings"] = map[string]any{"path": path, "host": csv(host)}
	case "kcp":
		ss["kcpSettings"] = map[string]any{"seed": l.get("seed", ""), "header": map[string]any{"type": l.get("headerType", "none")}}
	case "tcp":
		if l.get("headerType", "none") == "http" {
			ss["tcpSettings"] = map[string]any{"header": map[string]any{"type": "http",
				"request": map[string]any{"path": csv(path), "headers": map[string]any{"Host": csv(host)}}}}
		}
	}

	user := map[string]any{"id": l.ID, "encryption": l.get("encryption", "none")}
	if f := l.get("flow", ""); f != "" {
		user["flow"] = f
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"outbounds": []any{map[string]any{
			"protocol":       "vless",
			"settings":       map[string]any{"vnext": []any{map[string]any{"address": l.dialHost(), "port": l.Port, "users": []any{user}}}},
			"streamSettings": ss,
		}},
	}
	return json.Marshal(cfg)
}
