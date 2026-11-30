package privacypass

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/otus-foss/relay-server/internal/auth"
	"github.com/otus-foss/relay-server/internal/privacypass/pptest"
)

// A second Issuer on a key dir in use fails before it touches any file there.
func TestKeyDirLockFirst(t *testing.T) {
	e := newTestEnv(t, nil)
	orphan := filepath.Join(e.cfg.KeyDir, spentPrefix+strings.Repeat("ab", 32)+spentSuffix)
	tmp := filepath.Join(e.cfg.KeyDir, tmpPrefix+"x")
	for _, p := range []string{orphan, tmp} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before := dirSnapshot(t, e.cfg.KeyDir)
	// A clock that would make the second Issuer retire every key and make new ones.
	cfg := e.cfg
	cfg.Now = func() time.Time { return testEpoch.Add(10 * DefaultRotation) }
	cfg.AllowKeyReset = true
	_, err := New(cfg)
	if !errors.Is(err, errDirLocked) || !strings.Contains(err.Error(), "another relay is using RELAY_KEY_DIR") {
		t.Fatalf("second issuer: %v", err)
	}
	if !sameSnapshot(before, dirSnapshot(t, e.cfg.KeyDir)) {
		t.Fatal("the second issuer changed the key dir")
	}
	for _, p := range []string{orphan, tmp} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed by the second issuer", filepath.Base(p))
		}
	}

	// The mirror export reads a dir in use and changes nothing.
	doc, err := ExportMirror(Config{KeyDir: e.cfg.KeyDir, Now: e.clock.Now})
	if err != nil || !bytes.Equal(doc, e.iss.MirrorDocument()) {
		t.Fatalf("ExportMirror while running: %v", err)
	}
	if !sameSnapshot(before, dirSnapshot(t, e.cfg.KeyDir)) {
		t.Fatal("ExportMirror changed the key dir")
	}

	// Once the first one closes, the next one starts and cleans up.
	if err := e.iss.Close(); err != nil {
		t.Fatal(err)
	}
	e.iss = e.open()
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan store left")
	}
}

// Relays starting at the same time on an empty key dir: exactly one starts, and the dir holds
// that one's keys only.
func TestKeyDirConcurrentStart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	const n = 8
	var started atomic.Int32
	var wg sync.WaitGroup
	issuers := make([]*Issuer, n)
	for j := range n {
		wg.Go(func() {
			gen := &pptest.Generator{}
			iss, err := New(Config{
				PublicName:  testName,
				KeyDir:      dir,
				Now:         func() time.Time { return testEpoch },
				GenerateKey: gen.Generate,
			})
			switch {
			case err == nil:
				started.Add(1)
				issuers[j] = iss
			case !errors.Is(err, errDirLocked):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for _, iss := range issuers {
		if iss != nil {
			defer func() { _ = iss.Close() }()
		}
	}
	if started.Load() != 1 {
		t.Fatalf("%d issuers started", started.Load())
	}
	files, stores := keyFiles(t, dir)
	if len(files) != 2 || stores != 2 {
		t.Fatalf("files %v, %d stores", files, stores)
	}
}

func TestExportMirrorReadOnly(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := ExportMirror(Config{KeyDir: missing}); err == nil {
		t.Fatal("missing dir exported")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ExportMirror made the key dir")
	}
	for _, cfg := range []Config{{}, {KeyDir: missing, Rotation: time.Hour}, {KeyDir: missing, BatchMax: -1}} {
		if _, err := ExportMirror(cfg); err == nil {
			t.Fatalf("bad config %+v accepted", cfg)
		}
	}
	// No PublicName needed; a dir that is not locked is not locked by it either.
	e := newTestEnv(t, nil)
	want := e.iss.MirrorDocument()
	if err := e.iss.Close(); err != nil {
		t.Fatal(err)
	}
	doc, err := ExportMirror(Config{KeyDir: e.cfg.KeyDir, Now: e.clock.Now})
	if err != nil || !bytes.Equal(doc, want) {
		t.Fatalf("ExportMirror: %v", err)
	}
	e.iss = e.open()
}

// Close is final: nothing reopens a store, and calling it again is harmless.
func TestCloseFinal(t *testing.T) {
	e := newTestEnv(t, nil)
	if err := e.iss.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.iss.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	// A rotation is due, but Maintain does nothing after Close.
	before := dirSnapshot(t, e.cfg.KeyDir)
	e.clock.Set(testEpoch.Add(2 * DefaultRotation))
	if err := e.iss.Maintain(); err != nil {
		t.Fatal(err)
	}
	if !sameSnapshot(before, dirSnapshot(t, e.cfg.KeyDir)) {
		t.Fatal("Maintain after Close changed the key dir")
	}
	if e.iss.MirrorDocument() != nil {
		t.Fatal("mirror after Close")
	}
	if len(e.iss.Challenges()) != 0 {
		t.Fatal("challenges after Close")
	}
	assertStoresClosed(t, e.cfg.KeyDir)
	// Run after Close returns when its context ends.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.iss.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

// assertStoresClosed checks that no bbolt handle on a store in dir is open in this process: bbolt
// locks the file while open, so opening it again would time out.
func assertStoresClosed(t *testing.T, dir string) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, spentPrefix+"*"+spentSuffix))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		db, err := bolt.Open(p, 0o600, &bolt.Options{Timeout: 100 * time.Millisecond})
		if err != nil {
			t.Fatalf("%s still open: %v", filepath.Base(p), err)
		}
		_ = db.Close()
	}
}

// Authenticate, issuance over HTTP, Maintain across rotations and retirements, and Close all at
// once. Run with -race. Every call ends in a defined answer, and after Close no store is open.
func TestLifecycleConcurrent(t *testing.T) {
	for round := range 4 {
		e := newTestEnv(t, func(c *Config) { c.PoWBits, c.IssuancePerDay = 0, 0 })
		ctx := context.Background()
		var tokens []string
		for range 8 {
			tokens = append(tokens, e.token().AuthorizationValue())
		}
		stop := make(chan struct{})
		var wg sync.WaitGroup
		// Authenticate.
		for w := range 4 {
			wg.Go(func() {
				for j := 0; ; j++ {
					select {
					case <-stop:
						return
					default:
					}
					err := e.iss.Authenticate(ctx, tokens[(w+j)%len(tokens)])
					if err != nil && !errors.Is(err, auth.ErrUnauthorized) && !errors.Is(err, auth.ErrUnavailable) {
						t.Error(err)
					}
				}
			})
		}
		// Issuance through the handler.
		h := e.iss.Handler()
		for range 2 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					body := []byte{0, 2, 0}
					if k := e.iss.issuingKey(e.iss.st.Load(), e.clock.Now()); k != nil {
						ik, err := ParseIssuerKey(b64url(k.spki), k.notBefore.Unix())
						if err != nil {
							t.Error(err)
							return
						}
						req, _, err := NewTokenRequest(ik, TokenChallenge(testName), rand.Reader)
						if err != nil {
							t.Error(err)
							return
						}
						body = req.Marshal()
					}
					r := httptest.NewRequest("POST", TokenRequestPath, bytes.NewReader(body))
					r.RemoteAddr = testRemote
					r.Header.Set("Content-Type", MediaTokenRequest)
					w := httptest.NewRecorder()
					h.ServeHTTP(w, r)
					switch w.Code {
					case 200, 422, 503:
					default:
						t.Errorf("issuance: %d", w.Code)
					}
				}
			})
		}
		// Maintain across three periods: two rotations and two retirements.
		wg.Go(func() {
			for j := range 24 {
				e.clock.Set(testEpoch.Add(time.Duration(j) * DefaultRotation / 8))
				if err := e.iss.Maintain(); err != nil {
					t.Error(err)
				}
				_ = e.iss.MirrorDocument()
			}
		})
		// Close at a different point each round.
		time.Sleep(time.Duration(round) * 20 * time.Millisecond)
		if err := e.iss.Close(); err != nil {
			t.Error(err)
		}
		time.Sleep(10 * time.Millisecond)
		close(stop)
		wg.Wait()
		if err := e.iss.Maintain(); err != nil {
			t.Fatal(err)
		}
		assertStoresClosed(t, e.cfg.KeyDir)
		if err := e.iss.Authenticate(ctx, tokens[0]); !errors.Is(err, auth.ErrUnavailable) {
			t.Fatalf("after close: %v", err)
		}
	}
}
