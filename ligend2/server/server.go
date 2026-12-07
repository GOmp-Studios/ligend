// Package server implements the Ligend v2 server: an ordinary HTTPS site
// that turns into a proxy for requests carrying a valid client token.
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"

	"github.com/ZakharKutikov/ligend/ligend2/protocol"
	"github.com/ZakharKutikov/ligend/ligend2/store"
)

//go:embed site
var siteFS embed.FS

type Server struct {
	st       *store.Store
	Registry *Registry
	log      *slog.Logger
	dataDir  string

	path, subPath string
	domain        string
	allowPrivate  atomic.Bool

	replay   *protocol.ReplayCache
	dialer   net.Dialer
	site     http.Handler
	notFound []byte

	splitMu sync.Mutex
	splits  map[[8]byte]*splitSession

	tlsConf *tls.Config
	acme    *autocert.Manager
}

// New loads settings from the store. dataDir holds the certificate cache.
func New(st *store.Store, dataDir string, log *slog.Logger) (*Server, error) {
	s := &Server{
		st:       st,
		Registry: NewRegistry(st, log),
		log:      log,
		dataDir:  dataDir,
		path:     strings.TrimRight(st.Get(store.KeyPath), "/"),
		subPath:  strings.TrimRight(st.Get(store.KeySubPath), "/"),
		domain:   st.Get(store.KeyDomain),
		replay:   protocol.NewReplayCache(),
		splits:   map[[8]byte]*splitSession{},
	}
	if s.path == "" || s.path == "/" {
		return nil, errors.New("tunnel path is not configured (run `ligend init`)")
	}
	s.allowPrivate.Store(st.Get(store.KeyAllowLocal) == "1")
	s.dialer = net.Dialer{KeepAlive: 30 * time.Second, Control: s.dialControl}

	var siteRoot fs.FS
	if dir := st.Get(store.KeyWebRoot); dir != "" {
		siteRoot = os.DirFS(dir)
	} else {
		siteRoot, _ = fs.Sub(siteFS, "site")
	}
	s.notFound, _ = fs.ReadFile(siteRoot, "404.html")
	s.site = s.siteHandler(http.FileServerFS(siteRoot))

	if err := s.setupTLS(); err != nil {
		return nil, err
	}
	if err := s.Registry.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// TLSConfig is shared with the panel listener.
func (s *Server) TLSConfig() *tls.Config { return s.tlsConf.Clone() }

func (s *Server) setupTLS() error {
	conf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
	certFile, keyFile := s.st.Get(store.KeyCertFile), s.st.Get(store.KeyKeyFile)
	switch {
	case certFile != "" && keyFile != "":
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return fmt.Errorf("load certificate: %w", err)
		}
		conf.Certificates = []tls.Certificate{cert}
	case s.domain != "" && net.ParseIP(s.domain) == nil && s.domain != "localhost":
		s.acme = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(filepath.Join(s.dataDir, "certs")),
			HostPolicy: autocert.HostWhitelist(s.domain),
			Email:      s.st.Get(store.KeyACMEEmail),
		}
		conf.NextProtos = append(conf.NextProtos, acme.ALPNProto)
		conf.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// Requests through a CDN may carry another SNI; answer them
			// with the main certificate (works with Cloudflare "Full").
			if hello.ServerName != s.domain && !isACMEHello(hello) {
				h := *hello
				h.ServerName = s.domain
				return s.acme.GetCertificate(&h)
			}
			return s.acme.GetCertificate(hello)
		}
	default:
		s.log.Warn("no domain configured, using a self-signed certificate (testing only)")
		cert, err := selfSigned(s.domain)
		if err != nil {
			return err
		}
		conf.Certificates = []tls.Certificate{cert}
	}
	s.tlsConf = conf
	return nil
}

func isACMEHello(h *tls.ClientHelloInfo) bool {
	for _, p := range h.SupportedProtos {
		if p == acme.ALPNProto {
			return true
		}
	}
	return false
}

// Run serves HTTPS (and HTTP for ACME/redirects) until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	go s.Registry.Run(ctx)
	go s.reapSplits()

	port := s.st.GetInt(store.KeyPort, 443)
	httpsSrv := &http.Server{
		Handler:           s,
		TLSConfig:         s.tlsConf,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       3 * time.Minute,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	// Every proxied flow is an HTTP/2 stream; phones open hundreds at once.
	if err := http2.ConfigureServer(httpsSrv, &http2.Server{MaxConcurrentStreams: 4000, MaxUploadBufferPerStream: 16 << 20, MaxUploadBufferPerConnection: 64 << 20}); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	errc := make(chan error, 2)
	go func() { errc <- httpsSrv.ServeTLS(ln, "", "") }()

	var httpSrv *http.Server
	if hp := s.st.GetInt(store.KeyHTTPPort, 80); hp > 0 {
		var h http.Handler = http.HandlerFunc(redirectHTTPS)
		if s.acme != nil {
			h = s.acme.HTTPHandler(h)
		}
		httpSrv = &http.Server{Addr: net.JoinHostPort("", strconv.Itoa(hp)), Handler: h, ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				s.log.Warn("http listener", "error", err)
			}
		}()
	}
	s.log.Info("ligend server started", "port", port, "domain", s.domain)

	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	httpsSrv.Shutdown(sctx)
	if httpSrv != nil {
		httpSrv.Shutdown(sctx)
	}
	return err
}

func redirectHTTPS(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, s.path+"/"):
		s.handleTunnel(w, r, p[len(s.path)+1:])
	case s.subPath != "" && strings.HasPrefix(p, s.subPath+"/"):
		s.handleSub(w, r, p[len(s.subPath)+1:])
	default:
		s.site.ServeHTTP(w, r)
	}
}

func (s *Server) siteHandler(fsrv http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
			return
		}
		fsrv.ServeHTTP(&notFoundWriter{ResponseWriter: w, page: s.notFound}, r)
	})
}

// notFoundWriter swaps the plain-text 404 of http.FileServer for the site's page.
type notFoundWriter struct {
	http.ResponseWriter
	page  []byte
	is404 bool
}

func (w *notFoundWriter) WriteHeader(code int) {
	if code == http.StatusNotFound && w.page != nil {
		w.is404 = true
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Del("X-Content-Type-Options")
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *notFoundWriter) Write(b []byte) (int, error) {
	if w.is404 {
		if w.page != nil {
			w.ResponseWriter.Write(w.page)
			w.page = nil
		}
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

// handleTunnel authenticates and dispatches tunnel requests. Anything that
// fails authentication gets exactly what an unknown URL would get.
func (s *Server) handleTunnel(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	tok, err := protocol.ParseToken(parts[0])
	if err != nil || len(parts) > 2 {
		s.site.ServeHTTP(w, r)
		return
	}
	u := s.Registry.lookup(tok.UID)
	if u == nil || !tok.Verify(u.key) {
		s.site.ServeHTTP(w, r)
		return
	}
	now := time.Now()
	switch {
	case r.Method == http.MethodPost && len(parts) == 1:
		if !tok.Fresh(now) || !s.replay.Check(tok.Nonce, now) {
			s.site.ServeHTTP(w, r)
			return
		}
		s.handleStream(w, r, u)
	case r.Method == http.MethodGet && len(parts) == 1:
		if !tok.Fresh(now) || !s.replay.Check(tok.Nonce, now) {
			s.site.ServeHTTP(w, r)
			return
		}
		s.handleSplitDown(w, r, u, tok)
	case r.Method == http.MethodPost && len(parts) == 2:
		seq, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			s.site.ServeHTTP(w, r)
			return
		}
		s.handleSplitUp(w, r, u, tok, seq)
	default:
		s.site.ServeHTTP(w, r)
	}
}

func streamHeaders(w http.ResponseWriter, ct string) {
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request, u *user) {
	rc := http.NewResponseController(w)
	rc.EnableFullDuplex()
	streamHeaders(w, "application/octet-stream")
	rc.Flush()
	s.serveTunnel(r.Context(), u, r.Body, w, func() { rc.Flush() })
}

func (s *Server) splitSession(u *user, tok *protocol.Token, create bool) *splitSession {
	s.splitMu.Lock()
	defer s.splitMu.Unlock()
	ss := s.splits[tok.Nonce]
	if ss != nil && ss.u != u {
		return nil
	}
	if ss == nil && create {
		ss = newSplitSession(u)
		s.splits[tok.Nonce] = ss
	}
	return ss
}

func (s *Server) handleSplitDown(w http.ResponseWriter, r *http.Request, u *user, tok *protocol.Token) {
	ss := s.splitSession(u, tok, true)
	if ss == nil {
		s.site.ServeHTTP(w, r)
		return
	}
	ss.mu.Lock()
	dup := ss.attached
	ss.attached = true
	ss.mu.Unlock()
	if dup {
		s.site.ServeHTTP(w, r)
		return
	}
	defer func() {
		s.splitMu.Lock()
		delete(s.splits, tok.Nonce)
		s.splitMu.Unlock()
	}()
	rc := http.NewResponseController(w)
	streamHeaders(w, "text/event-stream")
	rc.Flush()
	s.serveTunnel(r.Context(), u, ss, w, func() { rc.Flush() })
}

func (s *Server) handleSplitUp(w http.ResponseWriter, r *http.Request, u *user, tok *protocol.Token, seq uint64) {
	ss := s.splitSession(u, tok, tok.Fresh(time.Now()))
	if ss == nil {
		s.site.ServeHTTP(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, splitMaxBody))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := ss.push(seq, body); err != nil {
		http.Error(w, "gone", http.StatusGone)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// handleSub serves a v2ray-style subscription: base64 of newline-separated links.
func (s *Server) handleSub(w http.ResponseWriter, r *http.Request, token string) {
	c, err := s.st.ClientBySub(token)
	if err != nil || r.Method != http.MethodGet || strings.Contains(token, "/") {
		s.site.ServeHTTP(w, r)
		return
	}
	links := BuildLinks(s.st.All(), c)
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("Ligend · "+c.Name)))
	h.Set("Profile-Update-Interval", "12")
	h.Set("Subscription-Userinfo", fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", c.Up, c.Down, c.LimitBytes, c.ExpireAt))
	io.WriteString(w, base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n"))))
}

// BuildLinks returns the share links for a client from server settings:
// a direct link and, if a CDN host is configured, a CDN link.
func BuildLinks(set map[string]string, c *store.Client) []string {
	key, err := protocol.DecodeKey(c.Key)
	if err != nil {
		return nil
	}
	domain := set[store.KeyDomain]
	port := set[store.KeyPort]
	if port == "" {
		port = "443"
	}
	fp := set[store.KeyFingerprint]
	direct := &protocol.Link{
		Key:         key,
		Addr:        net.JoinHostPort(domain, port),
		SNI:         domain,
		Host:        domain,
		Path:        set[store.KeyPath],
		Mode:        protocol.ModeAuto,
		Fingerprint: fp,
		Name:        domain,
	}
	links := []string{direct.String()}
	if cdn := set[store.KeyCDNHost]; cdn != "" {
		host, cport, err := net.SplitHostPort(cdn)
		if err != nil {
			host, cport = cdn, "443"
		}
		l := *direct
		l.Addr = net.JoinHostPort(host, cport)
		l.SNI, l.Host = host, host
		l.Mode = protocol.ModeSplit
		l.Name = domain + " CDN"
		links = append(links, l.String())
	}
	return links
}

func selfSigned(host string) (tls.Certificate, error) {
	if host == "" {
		host = "localhost"
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
