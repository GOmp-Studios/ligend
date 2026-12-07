// Package store keeps server settings, admin credentials and clients in SQLite.
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"

	"github.com/ZakharKutikov/ligend/ligend2/protocol"
)

// Setting keys.
const (
	KeyDomain      = "domain"        // public domain (SNI, certificate)
	KeyPort        = "port"          // main HTTPS port, default 443
	KeyHTTPPort    = "http_port"     // plain HTTP port for ACME + redirect, 0 = off
	KeyPath        = "path"          // secret tunnel path, e.g. /api/v2/a1b2c3
	KeySubPath     = "sub_path"      // subscription path prefix, e.g. /s/x9y8
	KeyPanelPort   = "panel_port"    // panel HTTPS port
	KeyPanelPath   = "panel_path"    // panel secret base path
	KeyACMEEmail   = "acme_email"    // Let's Encrypt account email (optional)
	KeyCertFile    = "cert_file"     // use these instead of Let's Encrypt
	KeyKeyFile     = "key_file"      //
	KeyCDNHost     = "cdn_host"      // optional CDN-proxied host:port, added as alt
	KeyWebRoot     = "web_root"      // custom cover site directory, empty = built-in
	KeySecret      = "secret"        // random secret for panel session cookies
	KeyAllowLocal  = "allow_private" // "1" lets clients reach private networks
	KeyFingerprint = "fp"            // default TLS fingerprint in links
)

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS admins (username TEXT PRIMARY KEY, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS clients (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	name       TEXT NOT NULL,
	key        TEXT NOT NULL UNIQUE,
	sub_token  TEXT NOT NULL UNIQUE,
	enabled    INTEGER NOT NULL DEFAULT 1,
	limit_bytes INTEGER NOT NULL DEFAULT 0,
	up         INTEGER NOT NULL DEFAULT 0,
	down       INTEGER NOT NULL DEFAULT 0,
	expire_at  INTEGER NOT NULL DEFAULT 0,
	note       TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL DEFAULT 0
);`)
	return err
}

// --- settings ---

func (s *Store) Get(key string) string {
	var v string
	s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v
}

func (s *Store) GetInt(key string, def int) int {
	if n, err := strconv.Atoi(s.Get(key)); err == nil {
		return n
	}
	return def
}

func (s *Store) Set(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) All() map[string]string {
	m := map[string]string{}
	rows, err := s.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return m
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		rows.Scan(&k, &v)
		m[k] = v
	}
	return m
}

// --- admins ---

func (s *Store) SetAdmin(user, pass string) error {
	h, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM admins`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO admins(username,hash) VALUES(?,?)`, user, string(h)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CheckAdmin(user, pass string) bool {
	var h string
	if err := s.db.QueryRow(`SELECT hash FROM admins WHERE username=?`, user).Scan(&h); err != nil {
		// Spend the same time as a real check.
		bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(h), []byte(pass)) == nil
}

func (s *Store) AdminName() string {
	var u string
	s.db.QueryRow(`SELECT username FROM admins LIMIT 1`).Scan(&u)
	return u
}

// --- clients ---

type Client struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Key        string `json:"key"`
	SubToken   string `json:"sub_token"`
	Enabled    bool   `json:"enabled"`
	LimitBytes int64  `json:"limit_bytes"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	ExpireAt   int64  `json:"expire_at"` // unix seconds, 0 = never
	Note       string `json:"note"`
	CreatedAt  int64  `json:"created_at"`
	LastSeen   int64  `json:"last_seen"`
}

// Active reports whether the client may connect right now.
func (c *Client) Active(now time.Time) bool {
	if !c.Enabled {
		return false
	}
	if c.ExpireAt > 0 && now.Unix() >= c.ExpireAt {
		return false
	}
	if c.LimitBytes > 0 && c.Up+c.Down >= c.LimitBytes {
		return false
	}
	return true
}

const clientCols = `id,name,key,sub_token,enabled,limit_bytes,up,down,expire_at,note,created_at,last_seen`

func scanClient(sc interface{ Scan(...any) error }) (*Client, error) {
	c := &Client{}
	err := sc.Scan(&c.ID, &c.Name, &c.Key, &c.SubToken, &c.Enabled, &c.LimitBytes, &c.Up, &c.Down, &c.ExpireAt, &c.Note, &c.CreatedAt, &c.LastSeen)
	return c, err
}

func (s *Store) Clients() ([]*Client, error) {
	rows, err := s.db.Query(`SELECT ` + clientCols + ` FROM clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) Client(id int64) (*Client, error) {
	return scanClient(s.db.QueryRow(`SELECT `+clientCols+` FROM clients WHERE id=?`, id))
}

func (s *Store) ClientBySub(token string) (*Client, error) {
	return scanClient(s.db.QueryRow(`SELECT `+clientCols+` FROM clients WHERE sub_token=?`, token))
}

func (s *Store) AddClient(c *Client) error {
	if c.Name == "" {
		return errors.New("name is required")
	}
	c.Key = protocol.EncodeKey(protocol.NewKey())
	c.SubToken = RandomHex(12)
	c.CreatedAt = time.Now().Unix()
	res, err := s.db.Exec(`INSERT INTO clients(name,key,sub_token,enabled,limit_bytes,expire_at,note,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		c.Name, c.Key, c.SubToken, c.Enabled, c.LimitBytes, c.ExpireAt, c.Note, c.CreatedAt)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateClient(c *Client) error {
	_, err := s.db.Exec(`UPDATE clients SET name=?,enabled=?,limit_bytes=?,expire_at=?,note=? WHERE id=?`,
		c.Name, c.Enabled, c.LimitBytes, c.ExpireAt, c.Note, c.ID)
	return err
}

func (s *Store) DeleteClient(id int64) error {
	_, err := s.db.Exec(`DELETE FROM clients WHERE id=?`, id)
	return err
}

func (s *Store) ResetTraffic(id int64) error {
	_, err := s.db.Exec(`UPDATE clients SET up=0, down=0 WHERE id=?`, id)
	return err
}

// RegenKey issues a new key and subscription token, cutting off old links.
func (s *Store) RegenKey(id int64) error {
	_, err := s.db.Exec(`UPDATE clients SET key=?, sub_token=? WHERE id=?`,
		protocol.EncodeKey(protocol.NewKey()), RandomHex(12), id)
	return err
}

// AddTraffic adds usage deltas and updates last_seen.
func (s *Store) AddTraffic(id, up, down, seen int64) error {
	_, err := s.db.Exec(`UPDATE clients SET up=up+?, down=down+?, last_seen=MAX(last_seen,?) WHERE id=?`, up, down, seen, id)
	return err
}

func RandomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
