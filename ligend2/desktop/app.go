//go:build windows

// Package desktop is the Windows client: a WebView2 window over the Go
// core, with a system-wide tunnel (wintun) or a system proxy.
package desktop

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/ZakharKutikov/ligend/ligend2/client"
	"github.com/ZakharKutikov/ligend/ligend2/profile"
	"github.com/ZakharKutikov/ligend/ligend2/protocol"
	"github.com/ZakharKutikov/ligend/ligend2/route"
	"github.com/ZakharKutikov/ligend/ligend2/socks"
	"github.com/ZakharKutikov/ligend/ligend2/vless"
	"github.com/ZakharKutikov/ligend/ligend2/vless/xray"
)

//go:embed ui.html
var uiHTML string

const windowTitle = "Ligend"

// Server is one entry of the server list shown in the UI.
type Server struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
	Mode string `json:"mode"`
}

// State is everything the UI renders; it polls GetState.
type State struct {
	Phase    string            `json:"phase"` // idle | connecting | connected | error
	Error    string            `json:"error"`
	Mode     string            `json:"mode"`
	Servers  []Server          `json:"servers"`
	Selected int               `json:"selected"`
	SubURL   string            `json:"sub_url"`
	Pings    map[string]string `json:"pings"`
	Testing  bool              `json:"testing"`
	Loading  bool              `json:"loading"`
	Server   string            `json:"server"`
	Addr     string            `json:"addr"`
	Route    string            `json:"route"`
	RTT      int64             `json:"rtt"`
	Up       int64             `json:"up"`
	Down     int64             `json:"down"`
	Since    int64             `json:"since"`
	Port     int               `json:"port"`
	Toast    string            `json:"toast"`
	Version  string            `json:"version"`
	Routing  string            `json:"routing"`   // smart | all
	RuRanges int               `json:"ru_ranges"` // Russian IP ranges loaded (0: tunnel cannot tell them apart)
}

type App struct {
	version string
	log     *slog.Logger

	mu      sync.Mutex
	cfg     *Config
	phase   string
	err     string
	pings   map[string]string
	testing bool
	loading bool
	toast   string
	since   time.Time
	gen     int  // bumped by Connect/Disconnect; a stale attempt tears down
	busy    bool // a connect attempt is running

	c     *client.Client
	vx    *xray.Client // set instead of c for a vless:// key
	tun   *tunSession
	proxy net.Listener
}

var ruRanges = route.New(route.Config{Mode: route.ModeSmart}).RussianRanges()

func newApp(version string) *App {
	a := &App{version: version, cfg: loadConfig(), phase: "idle", pings: map[string]string{}}
	f, err := os.OpenFile(filepath.Join(dataDir(), "ligend.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err == nil {
		a.log = slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelInfo}))
	} else {
		a.log = slog.New(slog.DiscardHandler)
	}
	// Undo a system proxy left behind by a crash.
	if a.cfg.SavedProxy != nil {
		writeProxy(*a.cfg.SavedProxy)
		a.cfg.SavedProxy = nil
		a.cfg.save()
	}
	return a
}

// entry is one saved key: either a Ligend link or a vless:// link.
type entry struct {
	name, addr, mode string
	ll               *protocol.Link
	vl               *vless.Link
}

func (a *App) entries() []entry {
	var out []entry
	for _, s := range a.cfg.Links {
		if strings.HasPrefix(s, vless.Scheme+"://") {
			if l, err := vless.Parse(s); err == nil {
				out = append(out, entry{name: l.Name, addr: l.Addr(), mode: "vless/" + l.Transport(), vl: l})
			}
		} else if l, err := protocol.ParseLink(s); err == nil {
			out = append(out, entry{name: l.Name, addr: l.Addr, mode: l.Mode, ll: l})
		}
	}
	return out
}

// --- methods bound to JavaScript (run on the UI thread: keep them quick) ---

func (a *App) GetState() State {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.importInbox()
	s := State{
		Phase: a.phase, Error: a.err, Mode: a.cfg.Mode, Selected: a.cfg.Selected,
		SubURL: a.cfg.SubURL, Pings: a.pings, Testing: a.testing, Loading: a.loading,
		Port: a.cfg.Settings.ProxyPort, Toast: a.toast, Version: a.version,
		Routing: a.cfg.Settings.Route, RuRanges: ruRanges,
	}
	a.toast = ""
	for _, e := range a.entries() {
		s.Servers = append(s.Servers, Server{Name: e.name, Addr: e.addr, Mode: e.mode})
	}
	if a.vx != nil && a.phase == "connected" {
		s.Up, s.Down = a.vx.Traffic()
		s.Since = a.since.Unix()
		s.Server, s.Addr, s.Route = a.vx.Link.Name, a.vx.Link.Addr(), "vless"
	}
	if a.c != nil && a.phase == "connected" {
		s.Up, s.Down = a.c.Traffic()
		s.Since = a.since.Unix()
		if r := a.c.Active(); r != nil {
			s.Server, s.Addr, s.Route, s.RTT = r.Name(), r.Addr(), r.Mode, r.RTT.Milliseconds()
		}
	}
	return s
}

// Import adds keys or loads a subscription URL.
func (a *App) Import(text string) {
	text = strings.TrimSpace(text)
	if profile.IsURL(text) {
		a.UpdateSubscription(text)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.importLocked(text)
}

func (a *App) importLocked(text string) {
	ls, err := profile.Keys(text)
	if err != nil {
		a.toast = "Не похоже на ключ Ligend или vless://"
		return
	}
	n := 0
	for _, s := range ls {
		dup := false
		for _, have := range a.cfg.Links {
			if have == s {
				dup = true
				break
			}
		}
		if !dup {
			a.cfg.Links = append(a.cfg.Links, s)
			n++
		}
	}
	a.cfg.save()
	if n > 0 {
		a.toast = fmt.Sprintf("Добавлено серверов: %d", n)
	} else {
		a.toast = "Эти ключи уже есть"
	}
}

func (a *App) UpdateSubscription(url string) {
	a.mu.Lock()
	if url == "" {
		url = a.cfg.SubURL
	}
	if url == "" || a.loading {
		a.mu.Unlock()
		return
	}
	a.loading = true
	a.mu.Unlock()
	go func() {
		ls, err := profile.FetchKeys(url)
		a.mu.Lock()
		defer a.mu.Unlock()
		a.loading = false
		if err != nil {
			a.toast = "Ошибка подписки: " + err.Error()
			return
		}
		a.cfg.SubURL = url
		a.cfg.Links = ls
		a.cfg.Selected = -1
		a.cfg.save()
		a.pings = map[string]string{}
		a.toast = "Подписка обновлена"
	}()
}

func (a *App) Select(i int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if i < -1 || i >= len(a.cfg.Links) {
		i = -1
	}
	a.cfg.Selected = i
	a.cfg.save()
	if a.phase == "connected" {
		a.toast = "Переподключитесь, чтобы применить"
	}
}

func (a *App) Remove(i int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if i < 0 || i >= len(a.cfg.Links) {
		return
	}
	a.cfg.Links = append(a.cfg.Links[:i], a.cfg.Links[i+1:]...)
	switch {
	case a.cfg.Selected == i:
		a.cfg.Selected = -1
	case a.cfg.Selected > i:
		a.cfg.Selected--
	}
	a.cfg.save()
}

func (a *App) ClearAll() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.Links, a.cfg.SubURL, a.cfg.Selected = nil, "", -1
	a.pings = map[string]string{}
	a.cfg.save()
}

func (a *App) SetMode(mode string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.phase != "idle" && a.phase != "error" {
		a.toast = "Сначала отключитесь"
		return
	}
	if mode == ModeProxy || mode == ModeTUN {
		a.cfg.Mode = mode
		a.cfg.save()
	}
}

func (a *App) GetSettings() Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.Settings
}

// SaveSettings stores settings sent as JSON; they apply on the next connect.
func (a *App) SaveSettings(js string) {
	s := defaultSettings()
	if err := json.Unmarshal([]byte(js), &s); err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.Settings = s.clean()
	a.cfg.save()
	if a.phase == "connected" {
		a.toast = "Настройки применятся при следующем подключении"
	}
}

func (a *App) ResetSettings() Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.Settings = defaultSettings()
	a.cfg.save()
	return a.cfg.Settings
}

// CheckRoute tells how a host or IP would be routed with the saved settings.
func (a *App) CheckRoute(host string) string {
	a.mu.Lock()
	set := a.cfg.Settings
	a.mu.Unlock()
	return route.New(set.routeConfig()).Explain(strings.TrimSpace(host))
}

// Test probes every server in the background.
func (a *App) Test() {
	a.mu.Lock()
	if a.testing {
		a.mu.Unlock()
		return
	}
	var ls []*protocol.Link
	var vs []*vless.Link
	for _, e := range a.entries() {
		if e.ll != nil {
			ls = append(ls, e.ll)
		} else {
			vs = append(vs, e.vl)
		}
	}
	a.testing = true
	a.mu.Unlock()
	go func() {
		pings := map[string]string{}
		for _, v := range vs { // vless: time to open a TCP connection to the server
			k := v.Name + "|" + v.Addr()
			t0 := time.Now()
			if c, err := net.DialTimeout("tcp", v.Addr(), 5*time.Second); err == nil {
				c.Close()
				pings[k] = fmt.Sprintf("%d мс", time.Since(t0).Milliseconds())
			} else {
				pings[k] = "недоступен"
			}
		}
		if len(ls) == 0 {
		} else if c, err := client.New(ls, nil); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			best := map[string]int64{}
			for _, r := range c.Test(ctx) {
				if r.Err != nil {
					continue
				}
				k := r.Name + "|" + r.Addr
				if v, ok := best[k]; !ok || r.RTT.Milliseconds() < v {
					best[k] = r.RTT.Milliseconds()
				}
			}
			cancel()
			c.Close()
			for _, l := range ls {
				k := l.Name + "|" + l.Addr
				if v, ok := best[k]; ok {
					pings[k] = fmt.Sprintf("%d мс", v)
				} else {
					pings[k] = "недоступен"
				}
			}
		}
		a.mu.Lock()
		a.pings, a.testing = pings, false
		a.mu.Unlock()
	}()
}

func (a *App) Connect() {
	a.mu.Lock()
	if a.phase == "connected" {
		a.mu.Unlock()
		return
	}
	if a.busy {
		a.toast = "Подождите, завершаю предыдущую попытку"
		a.mu.Unlock()
		return
	}
	es := a.entries()
	if len(es) == 0 {
		a.phase, a.err = "error", "Добавьте ключ или подписку"
		a.mu.Unlock()
		return
	}
	var ls []*protocol.Link
	var vl *vless.Link
	if a.cfg.Selected >= 0 && a.cfg.Selected < len(es) {
		es = es[a.cfg.Selected : a.cfg.Selected+1]
	}
	for _, e := range es {
		if e.ll != nil {
			ls = append(ls, e.ll)
		} else if vl == nil {
			vl = e.vl
		}
	}
	if len(ls) > 0 { // auto picks among Ligend servers; vless is used when chosen or when it is all there is
		vl = nil
	}
	mode, set := a.cfg.Mode, a.cfg.Settings
	port := set.ProxyPort
	a.phase, a.err = "connecting", ""
	a.gen++
	gen := a.gen
	a.busy = true
	a.mu.Unlock()
	go a.connect(gen, ls, vl, mode, port, set)
}

func (a *App) connect(gen int, ls []*protocol.Link, vl *vless.Link, mode string, port int, set Settings) {
	defer func() {
		a.mu.Lock()
		a.busy = false
		a.mu.Unlock()
	}()
	fail := func(msg string) {
		a.log.Warn("connect failed", "error", msg)
		a.mu.Lock()
		if a.gen == gen {
			a.phase, a.err = "error", msg
		}
		a.mu.Unlock()
	}
	var dial client.DialFunc
	var bd *boundDialer
	if mode == ModeTUN {
		bd = newBoundDialer(ls)
		dial = bd.Dial
	} else {
		dial = (&net.Dialer{KeepAlive: client.KeepAlive()}).DialContext
	}
	var c *client.Client
	var vx *xray.Client
	var be backend
	if vl != nil {
		cp := *vl
		if ip, err := resolveBefore(vl.Host); err == nil {
			cp.ConnectTo = ip
		}
		var ctl xray.Control
		if bd != nil {
			ctl = func(network, address string, rc syscall.RawConn) error {
				return bd.control(strings.HasSuffix(network, "4") || !strings.HasSuffix(network, "6"))(network, address, rc)
			}
		}
		var err error
		if vx, err = xray.Start(&cp, ctl); err != nil {
			fail("Не удалось запустить vless: " + err.Error())
			return
		}
		be = vx
	} else {
		client.SetTuning(set.Proto)
		var err error
		c, err = client.NewWithDialer(ls, a.log, dial)
		if err != nil {
			fail(err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		err = c.Start(ctx)
		cancel()
		if err != nil {
			c.Close()
			fail("Нет рабочего сервера: " + err.Error())
			return
		}
		be = c
	}
	closeBackend := func() {
		if c != nil {
			c.Close()
		} else {
			vx.Close()
		}
	}
	var err error

	rd := &routed{c: be, r: route.New(set.routeConfig()), direct: dial}
	if set.dnsVPN() {
		rd.dns = route.NewDNSGuard(set.DNS)
	}
	if bd != nil {
		rd.udp = bd.listenUDP
	}
	var ts *tunSession
	var ln net.Listener
	if mode == ModeTUN {
		ts, err = startTUN(rd, bd, set)
		if err != nil {
			closeBackend()
			fail(err.Error())
			return
		}
	} else {
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			closeBackend()
			fail(fmt.Sprintf("Порт %d занят", port))
			return
		}
		go (&socks.Server{D: rd, Log: a.log}).Serve(ln)
		prev, _ := readProxy()
		a.mu.Lock()
		a.cfg.SavedProxy = &prev
		a.cfg.save()
		a.mu.Unlock()
		writeProxy(ProxyState{Enable: 1, Server: fmt.Sprintf("127.0.0.1:%d", port), Override: proxyBypass})
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.c, a.vx, a.tun, a.proxy = c, vx, ts, ln
	if a.gen != gen { // cancelled while we were connecting
		a.disconnectLocked()
		return
	}
	a.phase, a.since = "connected", time.Now()
	a.log.Info("connected", "mode", mode)
}

func (a *App) Disconnect() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gen++
	a.disconnectLocked()
}

func (a *App) disconnectLocked() {
	if a.tun != nil {
		a.tun.Close()
		a.tun = nil
	}
	if a.proxy != nil {
		a.proxy.Close()
		a.proxy = nil
	}
	if a.cfg.SavedProxy != nil {
		writeProxy(*a.cfg.SavedProxy)
		a.cfg.SavedProxy = nil
		a.cfg.save()
	}
	if a.c != nil {
		a.c.Close()
		a.c = nil
	}
	if a.vx != nil {
		a.vx.Close()
		a.vx = nil
	}
	a.phase, a.err = "idle", ""
}

func (a *App) OpenLog() {
	windows.ShellExecute(0, nil, windows.StringToUTF16Ptr(filepath.Join(dataDir(), "ligend.log")), nil, nil, windows.SW_SHOWNORMAL)
}

// --- single instance and ligend2:// links ---

func inboxPath() string { return filepath.Join(dataDir(), "inbox.txt") }

// importInbox picks up links passed to a second instance. Caller holds a.mu.
func (a *App) importInbox() {
	b, err := os.ReadFile(inboxPath())
	if err != nil || len(b) == 0 {
		return
	}
	os.Remove(inboxPath())
	a.importLocked(string(b))
}

func registerURLScheme() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\ligend2`, registry.SET_VALUE)
	if err != nil {
		return
	}
	k.SetStringValue("", "URL:Ligend")
	k.SetStringValue("URL Protocol", "")
	k.Close()
	if k, _, err = registry.CreateKey(registry.CURRENT_USER, `Software\Classes\ligend2\DefaultIcon`, registry.SET_VALUE); err == nil {
		k.SetStringValue("", `"`+exe+`",0`)
		k.Close()
	}
	if k, _, err = registry.CreateKey(registry.CURRENT_USER, `Software\Classes\ligend2\shell\open\command`, registry.SET_VALUE); err == nil {
		k.SetStringValue("", `"`+exe+`" "%1"`)
		k.Close()
	}
}

var (
	user32              = windows.NewLazySystemDLL("user32.dll")
	findWindow          = user32.NewProc("FindWindowW")
	setForegroundWindow = user32.NewProc("SetForegroundWindow")
	showWindow          = user32.NewProc("ShowWindow")
)

func focusExisting() {
	title, _ := windows.UTF16PtrFromString(windowTitle)
	hwnd, _, _ := findWindow.Call(0, uintptr(unsafe.Pointer(title)))
	if hwnd != 0 {
		showWindow.Call(hwnd, 9) // SW_RESTORE
		setForegroundWindow.Call(hwnd)
	}
}

// Run starts the app. args may hold a ligend2:// link to import.
func Run(version string, args []string) {
	os.MkdirAll(dataDir(), 0o700)
	var link string
	for _, s := range args {
		if strings.HasPrefix(s, protocol.Scheme+"://") {
			link = s
		}
	}
	name, _ := windows.UTF16PtrFromString("Local\\LigendDesktop")
	h, err := windows.CreateMutex(nil, false, name)
	if err == windows.ERROR_ALREADY_EXISTS {
		if link != "" {
			f, err := os.OpenFile(inboxPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err == nil {
				f.WriteString(link + "\n")
				f.Close()
			}
		}
		focusExisting()
		return
	}
	defer windows.CloseHandle(h)
	registerURLScheme()

	a := newApp(version)
	if link != "" {
		os.WriteFile(inboxPath(), []byte(link+"\n"), 0o600)
	}
	defer a.Disconnect()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		DataPath:  filepath.Join(dataDir(), "webview"),
		WindowOptions: webview2.WindowOptions{
			Title: windowTitle, Width: 440, Height: 760, IconId: 1, Center: true,
		},
	})
	if w == nil {
		msg, _ := windows.UTF16PtrFromString("Не удалось открыть окно: установите Microsoft Edge WebView2 Runtime.")
		t, _ := windows.UTF16PtrFromString(windowTitle)
		windows.MessageBox(0, msg, t, windows.MB_ICONERROR)
		return
	}
	defer w.Destroy()
	for name, fn := range map[string]any{
		"getState": a.GetState, "importText": a.Import, "updateSub": a.UpdateSubscription,
		"selectServer": a.Select, "removeServer": a.Remove, "clearAll": a.ClearAll,
		"setMode": a.SetMode, "test": a.Test, "connect": a.Connect, "disconnect": a.Disconnect,
		"openLog": a.OpenLog, "getSettings": a.GetSettings, "saveSettings": a.SaveSettings,
		"resetSettings": a.ResetSettings, "checkRoute": a.CheckRoute,
	} {
		w.Bind(name, fn)
	}
	if a.cfg.Settings.AutoConnect {
		a.Connect()
	}
	w.SetHtml(uiHTML)
	w.Run()
}

// resolveBefore resolves a server name while DNS still goes out normally.
func resolveBefore(host string) (string, error) {
	if net.ParseIP(host) != nil {
		return host, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("cannot resolve %s", host)
	}
	return ips[0].Unmap().String(), nil
}
