package server

import (
	"errors"
	"io"
	"sync"
	"time"
)

// Split mode: the client opens GET /path/TOKEN for the download direction
// and sends the upload direction as POST /path/TOKEN/SEQ requests. POSTs may
// arrive out of order (CDNs use several connections), so they are reordered
// by sequence number before being fed to the tunnel.

const (
	splitMaxBody     = 4 << 20 // above the largest client upload (Tuning.UploadKB max 2048)
	splitMaxBuffered = 16 << 20
	splitMaxAhead    = 64
	splitOrphanTTL   = 30 * time.Second
)

var errSplitClosed = errors.New("split session closed")

type splitSession struct {
	u       *user
	created time.Time

	mu       sync.Mutex
	cond     *sync.Cond
	next     uint64
	pending  map[uint64][]byte
	queue    [][]byte
	queued   int
	closed   bool
	attached bool
}

func newSplitSession(u *user) *splitSession {
	s := &splitSession{u: u, created: time.Now(), pending: map[uint64][]byte{}}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// push stores an upload segment and blocks while too much data is buffered.
func (s *splitSession) push(seq uint64, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errSplitClosed
	}
	if seq < s.next {
		return nil // duplicate
	}
	if seq-s.next > splitMaxAhead {
		return errors.New("sequence too far ahead")
	}
	s.pending[seq] = data
	for {
		b, ok := s.pending[s.next]
		if !ok {
			break
		}
		delete(s.pending, s.next)
		s.next++
		if len(b) > 0 {
			s.queue = append(s.queue, b)
			s.queued += len(b)
		}
	}
	s.cond.Broadcast()
	for s.queued > splitMaxBuffered && !s.closed {
		s.cond.Wait()
	}
	return nil
}

// Read implements io.Reader over the reordered upload stream.
func (s *splitSession) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.queue) == 0 {
		if s.closed {
			return 0, io.EOF
		}
		s.cond.Wait()
	}
	n := copy(p, s.queue[0])
	if n == len(s.queue[0]) {
		s.queue = s.queue[1:]
	} else {
		s.queue[0] = s.queue[0][n:]
	}
	s.queued -= n
	s.cond.Broadcast()
	return n, nil
}

func (s *splitSession) Close() error {
	s.mu.Lock()
	s.closed = true
	s.cond.Broadcast()
	s.mu.Unlock()
	return nil
}

// reapSplits drops sessions whose download request never arrived.
func (srv *Server) reapSplits() {
	for range time.Tick(10 * time.Second) {
		srv.splitMu.Lock()
		for id, s := range srv.splits {
			s.mu.Lock()
			orphan := !s.attached && time.Since(s.created) > splitOrphanTTL
			s.mu.Unlock()
			if orphan {
				s.Close()
				delete(srv.splits, id)
			}
		}
		srv.splitMu.Unlock()
	}
}
