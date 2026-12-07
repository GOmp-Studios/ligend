// Command ligend is the Ligend v2 server, panel, admin tool and desktop client.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ZakharKutikov/ligend/ligend2/client"
	"github.com/ZakharKutikov/ligend/ligend2/panel"
	"github.com/ZakharKutikov/ligend/ligend2/protocol"
	"github.com/ZakharKutikov/ligend/ligend2/server"
	"github.com/ZakharKutikov/ligend/ligend2/socks"
	"github.com/ZakharKutikov/ligend/ligend2/store"
)

var version = "2.0.0"

const defaultDB = "/etc/ligend/ligend.db"

func usage() {
	fmt.Fprintf(os.Stderr, `Ligend %s

Server:
  ligend init    --domain D [--email E] [--port 443] [--panel-port N] [--admin-user U --admin-pass P]
  ligend server  [--db %s] [--debug]
  ligend info    show panel address and settings
  ligend passwd  --user U --pass P
  ligend add     NAME [--days N] [--gb N]   create a client and print its key

Client:
  ligend connect --link 'ligend2://...' [--link ...] [--socks 127.0.0.1:1080]
  ligend test    --link 'ligend2://...'    check every route of the link(s)

All server commands accept --db PATH (default %s).
`, version, defaultDB, defaultDB)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "server":
		err = cmdServer(args)
	case "info":
		err = cmdInfo(args)
	case "passwd":
		err = cmdPasswd(args)
	case "add":
		err = cmdAdd(args)
	case "connect":
		err = cmdConnect(args)
	case "test":
		err = cmdTest(args)
	case "version", "-v", "--version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func openDB(path string) (*store.Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return store.Open(path)
}

func randPath(prefixes ...string) string {
	p := prefixes[mrand.IntN(len(prefixes))]
	return p + store.RandomHex(6)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	db := fs.String("db", defaultDB, "database path")
	domain := fs.String("domain", "", "public domain pointing to this server")
	email := fs.String("email", "", "Let's Encrypt e-mail (optional)")
	port := fs.Int("port", 0, "HTTPS port (default 443)")
	panelPort := fs.Int("panel-port", 0, "panel port (default random)")
	adminUser := fs.String("admin-user", "", "panel login")
	adminPass := fs.String("admin-pass", "", "panel password")
	fs.Parse(args)

	st, err := openDB(*db)
	if err != nil {
		return err
	}
	defer st.Close()

	// Only fill what is missing so init can be re-run safely.
	setDefault := func(k, v string) {
		if st.Get(k) == "" {
			st.Set(k, v)
		}
	}
	if *domain != "" {
		st.Set(store.KeyDomain, *domain)
	}
	if st.Get(store.KeyDomain) == "" {
		return errors.New("--domain is required")
	}
	if *email != "" {
		st.Set(store.KeyACMEEmail, *email)
	}
	if *port != 0 {
		st.Set(store.KeyPort, strconv.Itoa(*port))
	}
	if *panelPort != 0 {
		st.Set(store.KeyPanelPort, strconv.Itoa(*panelPort))
	}
	setDefault(store.KeyPort, "443")
	setDefault(store.KeyHTTPPort, "80")
	setDefault(store.KeyPath, randPath("/api/v1/", "/static/js/", "/cdn/assets/", "/media/"))
	setDefault(store.KeySubPath, randPath("/feed/", "/rss/", "/u/"))
	setDefault(store.KeyPanelPort, strconv.Itoa(20000+mrand.IntN(40000)))
	setDefault(store.KeyPanelPath, "/"+store.RandomHex(8))
	setDefault(store.KeySecret, store.RandomHex(32))

	if *adminUser != "" && *adminPass != "" {
		if err := st.SetAdmin(*adminUser, *adminPass); err != nil {
			return err
		}
	} else if st.AdminName() == "" {
		return errors.New("--admin-user and --admin-pass are required on first init")
	}
	if cl, _ := st.Clients(); len(cl) == 0 {
		if err := st.AddClient(&store.Client{Name: "default", Enabled: true}); err != nil {
			return err
		}
	}
	return printInfo(st)
}

func printInfo(st *store.Store) error {
	set := st.All()
	host := set[store.KeyDomain]
	fmt.Printf("PANEL_URL=https://%s:%s%s/\n", host, set[store.KeyPanelPort], set[store.KeyPanelPath])
	fmt.Printf("PANEL_USER=%s\n", st.AdminName())
	fmt.Printf("TUNNEL_PATH=%s\n", set[store.KeyPath])
	if cl, _ := st.Clients(); len(cl) > 0 {
		links := server.BuildLinks(set, cl[0])
		if len(links) > 0 {
			fmt.Printf("FIRST_CLIENT=%s\nFIRST_LINK=%s\n", cl[0].Name, links[0])
		}
	}
	return nil
}

func cmdInfo(args []string) error {
	fs := flag.NewFlagSet("info", flag.ExitOnError)
	db := fs.String("db", defaultDB, "database path")
	fs.Parse(args)
	st, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer st.Close()
	return printInfo(st)
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	db := fs.String("db", defaultDB, "database path")
	user := fs.String("user", "", "login")
	pass := fs.String("pass", "", "password (min 8 chars)")
	fs.Parse(args)
	if *user == "" || len(*pass) < 8 {
		return errors.New("--user and --pass (min 8 chars) are required")
	}
	st, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.SetAdmin(*user, *pass)
}

func cmdAdd(args []string) error {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	db := fs.String("db", defaultDB, "database path")
	days := fs.Int("days", 0, "valid for N days (0 = forever)")
	gb := fs.Float64("gb", 0, "traffic limit in GB (0 = unlimited)")
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	fs.Parse(args)
	if name == "" {
		return errors.New("usage: ligend add NAME [--days N] [--gb N]")
	}
	st, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer st.Close()
	c := &store.Client{Name: name, Enabled: true, LimitBytes: int64(*gb * (1 << 30))}
	if *days > 0 {
		c.ExpireAt = time.Now().AddDate(0, 0, *days).Unix()
	}
	if err := st.AddClient(c); err != nil {
		return err
	}
	for _, l := range server.BuildLinks(st.All(), c) {
		fmt.Println(l)
	}
	return nil
}

func newLogger(debug bool) *slog.Logger {
	lvl := slog.LevelInfo
	if debug {
		lvl = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}

func cmdServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	db := fs.String("db", defaultDB, "database path")
	debug := fs.Bool("debug", false, "verbose logging")
	fs.Parse(args)
	log := newLogger(*debug)

	st, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer st.Close()

	srv, err := server.New(st, filepath.Dir(*db), log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The panel's restart button exits cleanly; systemd starts us again.
	ctx, restart := context.WithCancel(ctx)

	pn := panel.New(st, srv, log, version, restart)
	go func() {
		if err := pn.Run(ctx); err != nil {
			log.Error("panel stopped", "error", err)
		}
	}()
	return srv.Run(ctx)
}

type linkList []string

func (l *linkList) String() string     { return strings.Join(*l, ",") }
func (l *linkList) Set(s string) error { *l = append(*l, s); return nil }

func parseLinks(raw []string) ([]*protocol.Link, error) {
	var out []*protocol.Link
	for _, r := range raw {
		for _, line := range strings.Fields(r) {
			l, err := protocol.ParseLink(line)
			if err != nil {
				return nil, err
			}
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one --link is required")
	}
	return out, nil
}

func cmdConnect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	var links linkList
	fs.Var(&links, "link", "ligend2:// link (repeatable)")
	listen := fs.String("socks", "127.0.0.1:1080", "local SOCKS5 address")
	debug := fs.Bool("debug", false, "verbose logging")
	fs.Parse(args)
	ls, err := parseLinks(links)
	if err != nil {
		return err
	}
	log := newLogger(*debug)
	c, err := client.New(ls, log)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	err = c.Start(ctx)
	cancel()
	if err != nil {
		return fmt.Errorf("no working route: %w", err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	log.Info("SOCKS5 proxy ready", "listen", *listen)
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		ln.Close()
	}()
	err = (&socks.Server{D: c, Log: log}).Serve(ln)
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func cmdTest(args []string) error {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	var links linkList
	fs.Var(&links, "link", "ligend2:// link (repeatable)")
	fs.Parse(args)
	ls, err := parseLinks(links)
	if err != nil {
		return err
	}
	c, err := client.New(ls, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ok := false
	for _, r := range c.Test(ctx) {
		if r.Err != nil {
			fmt.Printf("FAIL  %-24s %-22s %-6s %v\n", r.Name, r.Addr, r.Mode, r.Err)
			continue
		}
		ok = true
		fmt.Printf("OK    %-24s %-22s %-6s %d ms\n", r.Name, r.Addr, r.Mode, r.RTT.Milliseconds())
	}
	if !ok {
		return errors.New("no working route")
	}
	return nil
}
