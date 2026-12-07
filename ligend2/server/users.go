package server

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ZakharKutikov/ligend/ligend2/protocol"
	"github.com/ZakharKutikov/ligend/ligend2/store"
)

// user is the in-memory state of one client.
type user struct {
	id   int64
	name string
	key  []byte

	up, down atomic.Int64 // usage not yet flushed to the store
	conns    atomic.Int32
	seen     atomic.Int64

	// ctx is cancelled when the client is disabled, deleted or re-keyed,
	// which tears down all of its tunnels.
	ctx    context.Context
	cancel context.CancelFunc
}

// Registry maps auth UIDs to active clients and accounts traffic.
type Registry struct {
	st  *store.Store
	log *slog.Logger

	mu    sync.RWMutex
	byUID map[protocol.UID]*user
	byID  map[int64]*user
}

func NewRegistry(st *store.Store, log *slog.Logger) *Registry {
	return &Registry{st: st, log: log, byUID: map[protocol.UID]*user{}, byID: map[int64]*user{}}
}

// Reload syncs the registry with the store. Clients that are no longer
// active lose their open tunnels.
func (r *Registry) Reload() error {
	clients, err := r.st.Clients()
	if err != nil {
		return err
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	keep := map[int64]bool{}
	for _, c := range clients {
		if !c.Active(now) {
			continue
		}
		key, err := protocol.DecodeKey(c.Key)
		if err != nil {
			continue
		}
		keep[c.ID] = true
		if u, ok := r.byID[c.ID]; ok && string(u.key) == string(key) {
			u.name = c.Name
			continue
		}
		if old, ok := r.byID[c.ID]; ok {
			r.drop(old)
		}
		u := &user{id: c.ID, name: c.Name, key: key}
		u.ctx, u.cancel = context.WithCancel(context.Background())
		r.byID[c.ID] = u
		r.byUID[protocol.UserID(key)] = u
	}
	for id, u := range r.byID {
		if !keep[id] {
			r.drop(u)
		}
	}
	return nil
}

// drop removes u and kills its tunnels. Pending traffic is flushed first.
func (r *Registry) drop(u *user) {
	r.flushUser(u)
	u.cancel()
	delete(r.byID, u.id)
	delete(r.byUID, protocol.UserID(u.key))
}

func (r *Registry) lookup(uid protocol.UID) *user {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.byUID[uid]
}

func (r *Registry) flushUser(u *user) {
	up, down := u.up.Swap(0), u.down.Swap(0)
	if up == 0 && down == 0 {
		return
	}
	if err := r.st.AddTraffic(u.id, up, down, u.seen.Load()); err != nil {
		u.up.Add(up)
		u.down.Add(down)
		r.log.Warn("flush traffic", "client", u.name, "error", err)
	}
}

// Flush writes accumulated traffic to the store and re-applies limits.
func (r *Registry) Flush() {
	r.mu.RLock()
	users := make([]*user, 0, len(r.byID))
	for _, u := range r.byID {
		users = append(users, u)
	}
	r.mu.RUnlock()
	for _, u := range users {
		r.flushUser(u)
	}
	if err := r.Reload(); err != nil {
		r.log.Warn("reload clients", "error", err)
	}
}

func (r *Registry) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			r.Flush()
			return
		case <-t.C:
			r.Flush()
		}
	}
}

// Online returns open tunnel counts per client id.
func (r *Registry) Online() map[int64]int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m := map[int64]int{}
	for id, u := range r.byID {
		if n := u.conns.Load(); n > 0 {
			m[id] = int(n)
		}
	}
	return m
}

// Pending returns unflushed traffic per client id, for live panel numbers.
func (r *Registry) Pending() map[int64][2]int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m := map[int64][2]int64{}
	for id, u := range r.byID {
		m[id] = [2]int64{u.up.Load(), u.down.Load()}
	}
	return m
}
