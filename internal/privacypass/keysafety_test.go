package privacypass

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/auth"
	"github.com/otus-foss/relay-server/internal/clientkey"
)

// logBuffer collects log output for tests.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *logBuffer) logger() *slog.Logger { return slog.New(slog.NewTextHandler(b, nil)) }

// dirSnapshot returns the names and contents of the key and store files in dir.
func dirSnapshot(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), keyPrefix) {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			out[e.Name()] = b
		}
		if strings.HasPrefix(e.Name(), spentPrefix) {
			out[e.Name()] = nil
		}
	}
	return out
}

func sameSnapshot(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok || !bytes.Equal(v, w) {
			return false
		}
	}
	return true
}

// A lost spent-nonce store must not silently come back empty: that would accept every spent token
// again.
func TestMissingSpentStore(t *testing.T) {
	e := newTestEnv(t, nil)
	ctx := context.Background()
	tok := e.token()
	if err := e.iss.Authenticate(ctx, tok.AuthorizationValue()); err != nil {
		t.Fatal(err)
	}
	k := e.iss.issuingKey(e.iss.st.Load(), e.clock.Now())
	store := k.spentPath(e.cfg.KeyDir)
	if err := e.iss.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(store); err != nil {
		t.Fatal(err)
	}
	_, err := New(e.cfg)
	if err == nil || !strings.Contains(err.Error(), "no spent-nonce store") ||
		!strings.Contains(err.Error(), filepath.Base(k.path)) {
		t.Fatalf("missing store: %v", err)
	}
	if _, err := os.Stat(store); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a failed start made a store")
	}

	// The operator may accept it explicitly; the spent token then works once more.
	var logs logBuffer
	e.cfg.AllowMissingSpentStore = true
	e.cfg.Logger = logs.logger()
	e.iss = e.open()
	if !strings.Contains(logs.String(), "spent-nonce store is missing") {
		t.Fatalf("no warning: %s", logs.String())
	}
	if err := e.iss.Authenticate(ctx, tok.AuthorizationValue()); err != nil {
		t.Fatal(err)
	}
}

// Every key file is made with its store, before the file appears.
func TestKeyMadeWithStore(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, k := range e.iss.keys {
		if k.store == nil {
			t.Fatal("key without an open store")
		}
		if _, err := os.Stat(k.spentPath(e.cfg.KeyDir)); err != nil {
			t.Fatal(err)
		}
	}
	// A file in the way of the next key: addKey refuses to replace it and leaves no store behind.
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.MkdirAll(filepath.Join(dir, keyFileName(testEpoch.Add(DefaultRotation))), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := e.cfg
	cfg.KeyDir = dir
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "save key") {
		t.Fatalf("clobbered: %v", err)
	}
	stores, _ := filepath.Glob(filepath.Join(dir, spentPrefix+"*"))
	if len(stores) != 1 {
		t.Fatalf("%d stores, want 1 (the first key's)", len(stores))
	}
}

func TestWriteFileNoClobber(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := writeFileNoClobber(path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := writeFileNoClobber(path, []byte("two")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "one" {
		t.Fatalf("contents %q", b)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("mode")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary files left: %d entries", len(entries))
	}
}

// One Maintain run with a wrong clock must not destroy the keys.
func TestClockJump(t *testing.T) {
	var logs logBuffer
	e := newTestEnv(t, func(c *Config) { c.Logger = logs.logger() })
	ctx := context.Background()
	tok := e.token()
	before := dirSnapshot(t, e.cfg.KeyDir)
	dirBefore := string(e.iss.DirectoryJSON())

	for _, jump := range []time.Duration{10 * 365 * 24 * time.Hour, -10 * 365 * 24 * time.Hour} {
		e.clock.Set(testEpoch.Add(jump))
		if err := e.iss.Maintain(); !errors.Is(err, errNoKeyFits) {
			t.Fatalf("jump %v: %v", jump, err)
		}
		if !sameSnapshot(before, dirSnapshot(t, e.cfg.KeyDir)) {
			t.Fatalf("jump %v changed the key dir", jump)
		}
		if string(e.iss.DirectoryJSON()) != dirBefore {
			t.Fatalf("jump %v changed the directory", jump)
		}
	}
	// A restart under the wrong clock fails too and changes nothing.
	if err := e.iss.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(e.cfg); !errors.Is(err, errNoKeyFits) {
		t.Fatalf("start with a wrong clock: %v", err)
	}
	if !sameSnapshot(before, dirSnapshot(t, e.cfg.KeyDir)) {
		t.Fatal("start with a wrong clock changed the key dir")
	}

	// Back to the right time: everything works, nothing was lost.
	e.clock.Set(testEpoch.Add(time.Hour))
	e.iss = e.open()
	if err := e.iss.Maintain(); err != nil {
		t.Fatal(err)
	}
	if !sameSnapshot(before, dirSnapshot(t, e.cfg.KeyDir)) {
		t.Fatal("keys changed after recovery")
	}
	if err := e.iss.Authenticate(ctx, tok.AuthorizationValue()); err != nil {
		t.Fatalf("token after recovery: %v", err)
	}
	if err := e.iss.Authenticate(ctx, tok.AuthorizationValue()); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("double spend after recovery: %v", err)
	}
}

// A key starting more than a period ahead (made under a clock that ran fast) is ignored and
// logged once, and does not keep the schedule from making the real next key.
func TestKeyTooFarAhead(t *testing.T) {
	var logs logBuffer
	e := newTestEnv(t, func(c *Config) { c.Logger = logs.logger() })
	P := DefaultRotation
	if err := e.iss.Close(); err != nil {
		t.Fatal(err)
	}
	// Leave key 0 alone; replace key 1 by a key five periods ahead, as a fast clock would.
	for _, k := range e.iss.keys[1:] {
		if err := os.Remove(k.path); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(k.spentPath(e.cfg.KeyDir)); err != nil {
			t.Fatal(err)
		}
	}
	far := testEpoch.Add(5 * P)
	fk, err := newKey(testKeys()[11], far, filepath.Join(e.cfg.KeyDir, keyFileName(far)))
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := encodeKeyPEM(fk.priv)
	if err != nil {
		t.Fatal(err)
	}
	st, err := openSpentStore(fk.spentPath(e.cfg.KeyDir), fk.id, DefaultSpentCap, true)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.close()
	if err := writeFileNoClobber(fk.path, pemBytes); err != nil {
		t.Fatal(err)
	}

	e.iss = e.open()
	if err := e.iss.Maintain(); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logs.String(), "starts more than a rotation period ahead"); n != 1 {
		t.Fatalf("logged %d times", n)
	}
	for _, doc := range [][]byte{e.iss.DirectoryJSON(), e.iss.MirrorDocument()} {
		for _, nb := range notBefores(directoryOf(t, doc)) {
			if nb == far.Unix() {
				t.Fatal("far key published")
			}
		}
	}
	files, _ := keyFiles(t, e.cfg.KeyDir)
	if !eq(files, []int64{testEpoch.Unix(), testEpoch.Add(P).Unix(), far.Unix()}) {
		t.Fatalf("files %v", files)
	}
	if _, err := os.Stat(fk.path); err != nil {
		t.Fatal("far key deleted")
	}
}

func TestKeyDirModeWarning(t *testing.T) {
	var logs logBuffer
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	newTestEnv(t, func(c *Config) { c.KeyDir = dir; c.Logger = logs.logger() })
	if !strings.Contains(logs.String(), "key dir is accessible to group or others") {
		t.Fatalf("no warning: %s", logs.String())
	}
	var quiet logBuffer
	newTestEnv(t, func(c *Config) { c.Logger = quiet.logger() })
	if strings.Contains(quiet.String(), "accessible") {
		t.Fatal("warning for a private dir")
	}
}

func TestReserveIssue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	id := [32]byte{3}
	s, err := openSpentStore(path, id, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.reserveIssue(3); err != nil {
		t.Fatal(err)
	}
	if !s.exhaustedFor(3) || s.exhaustedFor(2) {
		t.Fatal("exhaustedFor")
	}
	if err := s.reserveIssue(3); !errors.Is(err, errKeyExhausted) {
		t.Fatalf("over cap: %v", err)
	}
	if err := s.reserveIssue(2); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = openSpentStore(path, id, 5, false)
	if err != nil {
		t.Fatal(err)
	}
	if s.issued.Load() != 5 || !errors.Is(s.reserveIssue(1), errKeyExhausted) {
		t.Fatal("issued count lost")
	}
	_ = s.close()
	if _, err := openSpentStore(filepath.Join(t.TempDir(), "gone.db"), id, 5, false); !errors.Is(err, errSpentStoreGone) {
		t.Fatalf("missing store: %v", err)
	}

	// A store without an issued count (older format) counts every spent nonce as issued.
	path = filepath.Join(t.TempDir(), "old.db")
	s, err = openSpentStore(path, id, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	for j := range 2 {
		n := make([]byte, 32)
		n[0] = byte(j)
		if _, err := s.spend(n); err != nil {
			t.Fatal(err)
		}
	}
	s.issued.Store(0)
	_ = s.close()
	s, err = openSpentStore(path, id, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	if s.issued.Load() != 2 {
		t.Fatalf("issued %d, want 2", s.issued.Load())
	}
}

func TestLimiterCheck(t *testing.T) {
	l := newLimiter(3, 1)
	now := testEpoch
	ka, kb := clientkey.Key{1}, clientkey.Key{2}
	if ok, _ := l.check(ka, 3, now); !ok {
		t.Fatal("fresh client")
	}
	if ok, retry := l.check(ka, 4, now); ok || retry != 24*time.Hour {
		t.Fatal("over the limit in one request")
	}
	if len(l.m) != 0 {
		t.Fatal("check added a client")
	}
	if ok, _, err := l.take(ka, 2, now); !ok || err != nil {
		t.Fatal("take")
	}
	if ok, _ := l.check(ka, 2, now); ok {
		t.Fatal("check ignores counted tokens")
	}
	if ok, _ := l.check(ka, 1, now); !ok {
		t.Fatal("last token")
	}
	if l.m[ka].total() != 2 {
		t.Fatal("check counted")
	}
	// The table is full, but check never adds: it answers by the limit alone.
	if ok, _ := l.check(kb, 1, now); !ok || len(l.m) != 1 {
		t.Fatal("check on a full table")
	}
}

// A small step back of the clock makes an extra key. The next key must still be made as soon as
// the current one issues, and the directory and the mirror stay at three keys, the directory
// naming only keys the mirror names.
func TestNextKeyAfterClockStepBack(t *testing.T) {
	e := newTestEnv(t, nil)
	P := DefaultRotation
	ctx := context.Background()
	check := func(at time.Time) (dir, mirror []int64) {
		t.Helper()
		e.clock.Set(at)
		if err := e.iss.Maintain(); err != nil {
			t.Fatal(err)
		}
		dir = notBefores(directoryOf(t, e.iss.DirectoryJSON()))
		mirror = notBefores(directoryOf(t, e.iss.MirrorDocument()))
		if len(dir) > MaxPublished || len(mirror) > MaxPublished {
			t.Fatalf("at %v: directory %v, mirror %v", at.Sub(testEpoch), dir, mirror)
		}
		in := map[int64]bool{}
		for _, nb := range mirror {
			in[nb] = true
		}
		for _, nb := range dir {
			if !in[nb] {
				t.Fatalf("at %v: directory %v names a key the mirror %v lacks", at.Sub(testEpoch), dir, mirror)
			}
		}
		if e.iss.issuingKey(e.iss.st.Load(), at) == nil {
			t.Fatalf("at %v: no issuing key", at.Sub(testEpoch))
		}
		return dir, mirror
	}
	// The clock steps back an hour right after the first start: key 0 has not started, so a key
	// issues at once (E).
	stepBack := testEpoch.Add(-time.Hour)
	check(stepBack)
	tokE := e.token()
	if e.issuerKey().NotBefore != stepBack.Unix() {
		t.Fatal("no extra key after the step back")
	}
	check(testEpoch)
	// Key 1 issues: E, key 0 and key 1 are live, and key 2 must be made now, not when E retires.
	T := func(n int) int64 { return testEpoch.Add(time.Duration(n) * P).Unix() }
	dir, mirror := check(testEpoch.Add(P))
	files, _ := keyFiles(t, e.cfg.KeyDir)
	if !eq(files, []int64{stepBack.Unix(), T(0), T(1), T(2)}) {
		t.Fatalf("files %v", files)
	}
	if !eq(mirror, []int64{T(2), T(1), T(0)}) || !eq(dir, []int64{T(1), T(0)}) {
		t.Fatalf("directory %v, mirror %v", dir, mirror)
	}
	// E is no longer listed but still verifies until it retires.
	if err := e.iss.Authenticate(ctx, tokE.AuthorizationValue()); err != nil {
		t.Fatalf("token of the extra key: %v", err)
	}
	// Key 2 is published two days ahead.
	if dir, _ := check(testEpoch.Add(2*P - PublishAhead)); !eq(dir, []int64{T(2), T(1), T(0)}) {
		t.Fatalf("directory %v", dir)
	}
	check(testEpoch.Add(2*P - time.Hour))
	if files, _ := keyFiles(t, e.cfg.KeyDir); !eq(files, []int64{T(0), T(1), T(2)}) {
		t.Fatalf("files after E retired: %v", files)
	}
	if dir, mirror := check(testEpoch.Add(2 * P)); !eq(dir, []int64{T(2), T(1)}) || !eq(mirror, []int64{T(3), T(2), T(1)}) {
		t.Fatalf("directory %v, mirror %v", dir, mirror)
	}
}

// listed keeps the issuing key and the next key whatever else is live.
func TestListed(t *testing.T) {
	s := schedule{period: DefaultRotation}
	P := DefaultRotation
	mk := func(nb time.Time) *key { return &key{notBefore: nb} }
	now := testEpoch
	old2, old1, cur := mk(now.Add(-2*time.Hour)), mk(now.Add(-time.Hour)), mk(now)
	next, later := mk(now.Add(P/2)), mk(now.Add(P))
	got := s.listed([]*key{old2, old1, cur, next, later}, now)
	if len(got) != 3 || got[0] != next || got[1] != cur || got[2] != old1 {
		t.Fatal("listed")
	}
	got = s.listed([]*key{cur, next, later}, now)
	if len(got) != 3 || got[0] != later || got[1] != next || got[2] != cur {
		t.Fatal("listed ahead")
	}
	if len(s.listed(nil, now)) != 0 {
		t.Fatal("listed empty")
	}
}
