// Package panel is the web admin panel: clients, subscriptions, settings.
package panel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/ZakharKutikov/ligend/ligend2/server"
	"github.com/ZakharKutikov/ligend/ligend2/store"
)

//go:embed index.html
var indexHTML string

const cookieName = "lgd_session"

type Panel struct {
	st      *store.Store
	srv     *server.Server
	log     *slog.Logger
	base    string
	secret  []byte
	version string
	started time.Time
	restart func()

	failMu sync.Mutex
	fails  map[string][]time.Time
}

func New(st *store.Store, srv *server.Server, log *slog.Logger, version string, restart func()) *Panel {
	return &Panel{
		st:      st,
		srv:     srv,
		log:     log,
		base:    strings.TrimRight(st.Get(store.KeyPanelPath), "/"),
		secret:  []byte(st.Get(store.KeySecret)),
		version: version,
		started: time.Now(),
		restart: restart,
		fails:   map[string][]time.Time{},
	}
}

func (p *Panel) Run(ctx context.Context) error {
	port := p.st.GetInt(store.KeyPanelPort, 0)
	if port == 0 {
		return nil
	}
	hs := &http.Server{
		Handler:           p,
		TLSConfig:         p.srv.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(p.log.Handler(), slog.LevelDebug),
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		hs.Close()
	}()
	p.log.Info("panel started", "port", port)
	if err := hs.ServeTLS(ln, "", ""); err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (p *Panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if p.base == "" || (path != p.base && !strings.HasPrefix(path, p.base+"/")) {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(path, p.base)
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	switch {
	case rest == "":
		http.Redirect(w, r, p.base+"/", http.StatusFound)
	case rest == "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, strings.ReplaceAll(indexHTML, "{{BASE}}", p.base))
	case rest == "/api/login":
		p.handleLogin(w, r)
	case strings.HasPrefix(rest, "/api/"):
		if !p.authed(r) {
			jsonErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-Ligend") != "1" {
			jsonErr(w, http.StatusForbidden, "missing header")
			return
		}
		p.api(w, r, strings.TrimPrefix(rest, "/api"))
	default:
		http.NotFound(w, r)
	}
}

// --- auth ---

func (p *Panel) sign(s string) string {
	m := hmac.New(sha256.New, p.secret)
	m.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (p *Panel) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	val, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(p.sign(val))) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(val)
	if err != nil {
		return false
	}
	exp, user, _ := strings.Cut(string(raw), "|")
	ts, _ := strconv.ParseInt(exp, 10, 64)
	return time.Now().Unix() < ts && user == p.st.AdminName()
}

func clientIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func (p *Panel) tooManyFails(ip string) bool {
	p.failMu.Lock()
	defer p.failMu.Unlock()
	now := time.Now()
	f := p.fails[ip]
	for len(f) > 0 && now.Sub(f[0]) > 15*time.Minute {
		f = f[1:]
	}
	p.fails[ip] = f
	return len(f) >= 5
}

func (p *Panel) addFail(ip string) {
	p.failMu.Lock()
	p.fails[ip] = append(p.fails[ip], time.Now())
	p.failMu.Unlock()
}

func (p *Panel) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ip := clientIP(r)
	if p.tooManyFails(ip) {
		jsonErr(w, http.StatusTooManyRequests, "Слишком много попыток, подождите 15 минут")
		return
	}
	var req struct{ User, Pass string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil || !p.st.CheckAdmin(req.User, req.Pass) {
		p.addFail(ip)
		p.log.Warn("panel login failed", "ip", ip)
		jsonErr(w, http.StatusUnauthorized, "Неверный логин или пароль")
		return
	}
	exp := time.Now().Add(7 * 24 * time.Hour)
	val := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(exp.Unix(), 10) + "|" + req.User))
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: val + "." + p.sign(val), Path: p.base + "/",
		Expires: exp, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, map[string]bool{"ok": true})
}

// --- API ---

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (p *Panel) api(w http.ResponseWriter, r *http.Request, path string) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case path == "/logout" && r.Method == http.MethodPost:
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: p.base + "/", MaxAge: -1})
		writeJSON(w, map[string]bool{"ok": true})
	case path == "/status":
		writeJSON(w, p.status())
	case path == "/clients" && r.Method == http.MethodGet:
		p.listClients(w)
	case path == "/clients" && r.Method == http.MethodPost:
		p.saveClient(w, r, 0)
	case len(parts) >= 2 && parts[0] == "clients":
		id, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			jsonErr(w, http.StatusNotFound, "not found")
			return
		}
		p.clientAction(w, r, id, strings.Join(parts[2:], "/"))
	case path == "/settings" && r.Method == http.MethodGet:
		p.getSettings(w)
	case path == "/settings" && r.Method == http.MethodPut:
		p.putSettings(w, r)
	case path == "/password" && r.Method == http.MethodPost:
		p.changePassword(w, r)
	case path == "/restart" && r.Method == http.MethodPost:
		writeJSON(w, map[string]bool{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); p.restart() }()
	default:
		jsonErr(w, http.StatusNotFound, "not found")
	}
}

type clientView struct {
	*store.Client
	Online int      `json:"online"`
	Links  []string `json:"links"`
	SubURL string   `json:"sub_url"`
}

func (p *Panel) subURL(set map[string]string, c *store.Client) string {
	if set[store.KeySubPath] == "" {
		return ""
	}
	host := set[store.KeyDomain]
	if port := set[store.KeyPort]; port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	}
	return "https://" + host + set[store.KeySubPath] + "/" + c.SubToken
}

func (p *Panel) listClients(w http.ResponseWriter) {
	clients, err := p.st.Clients()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	set := p.st.All()
	online := p.srv.Registry.Online()
	pending := p.srv.Registry.Pending()
	out := []clientView{}
	for _, c := range clients {
		if d, ok := pending[c.ID]; ok {
			c.Up += d[0]
			c.Down += d[1]
		}
		out = append(out, clientView{Client: c, Online: online[c.ID], Links: server.BuildLinks(set, c), SubURL: p.subURL(set, c)})
	}
	writeJSON(w, out)
}

func (p *Panel) saveClient(w http.ResponseWriter, r *http.Request, id int64) {
	var req struct {
		Name       string `json:"name"`
		Enabled    bool   `json:"enabled"`
		LimitBytes int64  `json:"limit_bytes"`
		ExpireAt   int64  `json:"expire_at"`
		Note       string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad json")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 {
		jsonErr(w, http.StatusBadRequest, "Укажите имя (до 64 символов)")
		return
	}
	c := &store.Client{ID: id, Name: req.Name, Enabled: req.Enabled, LimitBytes: max(req.LimitBytes, 0), ExpireAt: max(req.ExpireAt, 0), Note: req.Note}
	var err error
	if id == 0 {
		err = p.st.AddClient(c)
	} else {
		err = p.st.UpdateClient(c)
	}
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p.srv.Registry.Reload()
	writeJSON(w, c)
}

func (p *Panel) clientAction(w http.ResponseWriter, r *http.Request, id int64, action string) {
	c, err := p.st.Client(id)
	if err != nil {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	switch {
	case action == "" && r.Method == http.MethodPut:
		p.saveClient(w, r, id)
		return
	case action == "" && r.Method == http.MethodDelete:
		err = p.st.DeleteClient(id)
	case action == "reset" && r.Method == http.MethodPost:
		p.srv.Registry.Flush()
		err = p.st.ResetTraffic(id)
	case action == "regen" && r.Method == http.MethodPost:
		err = p.st.RegenKey(id)
	case action == "qr" && r.Method == http.MethodGet:
		set := p.st.All()
		text := p.subURL(set, c)
		if r.URL.Query().Get("sub") != "1" {
			links := server.BuildLinks(set, c)
			i, _ := strconv.Atoi(r.URL.Query().Get("i"))
			if i < 0 || i >= len(links) {
				jsonErr(w, http.StatusNotFound, "no such link")
				return
			}
			text = links[i]
		}
		png, err := qrcode.Encode(text, qrcode.Medium, 360)
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(png)
		return
	default:
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	p.srv.Registry.Reload()
	writeJSON(w, map[string]bool{"ok": true})
}

// Settings editable from the panel. Changes to ports, paths, domain and
// certificates take effect after a restart.
var editable = map[string]bool{
	store.KeyDomain: true, store.KeyPort: true, store.KeyHTTPPort: true, store.KeyPath: true,
	store.KeySubPath: true, store.KeyPanelPort: true, store.KeyPanelPath: true, store.KeyACMEEmail: true,
	store.KeyCertFile: true, store.KeyKeyFile: true, store.KeyCDNHost: true, store.KeyWebRoot: true,
	store.KeyAllowLocal: true, store.KeyFingerprint: true,
}

func (p *Panel) getSettings(w http.ResponseWriter) {
	all := p.st.All()
	out := map[string]string{"admin_user": p.st.AdminName()}
	for k := range editable {
		out[k] = all[k]
	}
	writeJSON(w, out)
}

func validPath(s string) bool {
	if len(s) < 2 || s[0] != '/' || strings.HasSuffix(s, "/") || strings.Contains(s, "//") {
		return false
	}
	for _, r := range s {
		if !(r == '/' || r == '-' || r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func (p *Panel) putSettings(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad json")
		return
	}
	for k, v := range req {
		if !editable[k] {
			continue
		}
		v = strings.TrimSpace(v)
		if err := validateSetting(k, v); err != nil {
			jsonErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := p.st.Set(k, v); err != nil {
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func validateSetting(k, v string) error {
	switch k {
	case store.KeyPort, store.KeyPanelPort:
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("неверный порт: %q", v)
		}
	case store.KeyHTTPPort:
		if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 65535 {
			return fmt.Errorf("неверный порт: %q", v)
		}
	case store.KeyPath, store.KeyPanelPath:
		if !validPath(v) {
			return fmt.Errorf("путь должен начинаться с / и содержать только латиницу, цифры, -_./: %q", v)
		}
	case store.KeySubPath:
		if v != "" && !validPath(v) {
			return fmt.Errorf("неверный путь подписки: %q", v)
		}
	case store.KeyDomain:
		if v == "" || strings.ContainsAny(v, "/: ") {
			return errors.New("неверный домен")
		}
	}
	return nil
}

func (p *Panel) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ User, Old, New string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad json")
		return
	}
	if !p.st.CheckAdmin(p.st.AdminName(), req.Old) {
		jsonErr(w, http.StatusForbidden, "Текущий пароль неверен")
		return
	}
	if len(req.New) < 8 || strings.TrimSpace(req.User) == "" {
		jsonErr(w, http.StatusBadRequest, "Логин обязателен, пароль — минимум 8 символов")
		return
	}
	if err := p.st.SetAdmin(strings.TrimSpace(req.User), req.New); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
