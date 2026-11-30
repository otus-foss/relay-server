package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otus-foss/relay-server/internal/metrics"
)

const copyBufferSize = 32 << 10

var copyBuffers = sync.Pool{New: func() any {
	b := make([]byte, copyBufferSize)
	return &b
}}

var errByteLimit = errors.New("proxy: tunnel byte limit")

// tunnel copies bytes both ways until both directions end or a limit closes it.
type tunnel struct {
	s        *Server
	client   net.Conn
	up       net.Conn
	start    time.Time
	maxBytes int64
	idle     time.Duration
	lifetime time.Duration

	total atomic.Int64
	// last is the time of the last byte moved, as nanoseconds since start (monotonic).
	last atomic.Int64

	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
	reason  string
}

// runTunnel runs the tunnel and returns why it closed, one of the reason* constants.
func (s *Server) runTunnel(client net.Conn, clientR io.Reader, up net.Conn) string {
	t := &tunnel{
		s:        s,
		client:   client,
		up:       up,
		start:    time.Now(),
		maxBytes: s.cfg.TunnelMaxBytes,
		idle:     s.cfg.TunnelIdle,
		lifetime: s.cfg.TunnelLifetime,
	}
	t.mu.Lock()
	t.timer = time.AfterFunc(min(t.idle, t.lifetime), t.watch)
	t.mu.Unlock()
	defer t.stopWatch()

	// A forced Shutdown or Close cancels s.ctx and closes the client connection, but a read
	// blocked on the upstream (for example after the client half-closed) would only notice at
	// the idle limit. Closing both sides here ends it at once.
	shutDone := make(chan struct{})
	stopShut := context.AfterFunc(s.ctx, func() {
		defer close(shutDone)
		t.shut(reasonShutdown)
	})
	defer func() {
		if !stopShut() {
			// The callback has started: wait for it, so it never outlives the tunnel.
			<-shutDone
		}
	}()

	// The first bytes must start a TLS handshake record. This keeps SSH, VPNs and plain HTTP
	// out of the relay.
	var first [2]byte
	if _, err := io.ReadFull(clientR, first[:]); err != nil {
		t.shut(t.errorReason())
		return t.closeReason()
	}
	t.touch()
	if first != [2]byte{0x16, 0x03} {
		t.shut(reasonNotTLS)
		return t.closeReason()
	}
	t.total.Add(int64(len(first)))
	if _, err := up.Write(first[:]); err != nil {
		t.shut(t.errorReason())
		return t.closeReason()
	}
	s.m.bytesUp.Add(uint64(len(first)))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer s.recoverPanic()
		t.finish(client, t.pipe(client, up, s.m.bytesDown))
	}()
	t.finish(up, t.pipe(up, clientR, s.m.bytesUp))
	wg.Wait()
	t.shut(reasonDone)
	return t.closeReason()
}

// pipe copies src to dst and returns the read error that ended it (io.EOF for a clean end).
func (t *tunnel) pipe(dst net.Conn, src io.Reader, moved *metrics.Counter) error {
	bp := copyBuffers.Get().(*[]byte)
	defer copyBuffers.Put(bp)
	buf := *bp
	for {
		n, err := src.Read(buf)
		if n > 0 {
			t.touch()
			if t.total.Add(int64(n)) > t.maxBytes {
				t.shut(reasonBytes)
				return errByteLimit
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
			moved.Add(uint64(n))
			t.touch()
		}
		if err != nil {
			return err
		}
	}
}

// finish ends one direction. A clean end half-closes dst so the other direction keeps going;
// anything else closes the tunnel.
func (t *tunnel) finish(dst net.Conn, err error) {
	if errors.Is(err, io.EOF) && closeWrite(dst) == nil {
		return
	}
	t.shut(t.errorReason())
}

func (t *tunnel) errorReason() string {
	if t.s.ctx.Err() != nil {
		return reasonShutdown
	}
	return reasonError
}

func (t *tunnel) touch() { t.last.Store(int64(time.Since(t.start))) }

// watch runs from the timer: it closes the tunnel at the lifetime or idle limit, or re-arms.
func (t *tunnel) watch() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return
	}
	age := time.Since(t.start)
	if age >= t.lifetime {
		t.shutLocked(reasonLifetime)
		return
	}
	quiet := age - time.Duration(t.last.Load())
	if quiet >= t.idle {
		t.shutLocked(reasonIdle)
		return
	}
	t.timer.Reset(min(t.idle-quiet, t.lifetime-age))
}

func (t *tunnel) stopWatch() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopped = true
	t.timer.Stop()
}

// shut closes both sides once and records the first reason.
func (t *tunnel) shut(reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.shutLocked(reason)
}

func (t *tunnel) shutLocked(reason string) {
	if t.reason != "" {
		return
	}
	t.reason = reason
	if reason == reasonDone {
		// Both directions ended cleanly; a normal close is fine.
		_ = t.client.Close()
	} else {
		hardClose(t.client)
	}
	_ = t.up.Close()
}

func (t *tunnel) closeReason() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.reason
}
