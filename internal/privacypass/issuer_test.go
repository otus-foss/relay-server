package privacypass

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/auth"
)

func TestSpentStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.db")
	id := [32]byte{1}
	s, err := openSpentStore(path, id, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	n1, n2 := make([]byte, 32), make([]byte, 32)
	n2[0] = 1
	if fresh, err := s.spend(n1); !fresh || err != nil {
		t.Fatal("first spend")
	}
	if fresh, err := s.spend(n1); fresh || err != nil {
		t.Fatal("second spend")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal("second close")
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("store mode: %v", err)
	}

	// Survives a restart, keeps its count, refuses another key.
	if _, err := openSpentStore(path, [32]byte{2}, 3, true); err == nil {
		t.Fatal("opened for another key")
	}
	s, err = openSpentStore(path, id, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	if fresh, err := s.spend(n1); fresh || err != nil {
		t.Fatal("spent nonce forgotten after restart")
	}
	if s.n.Load() != 1 {
		t.Fatal("count lost")
	}
	if fresh, err := s.spend(n2); !fresh || err != nil {
		t.Fatal("n2")
	}
	n3 := append([]byte(nil), n2...)
	n3[1] = 1
	if fresh, err := s.spend(n3); !fresh || err != nil || s.n.Load() != 3 {
		t.Fatal("n3")
	}
	n4 := append([]byte(nil), n3...)
	n4[2] = 1
	if _, err := s.spend(n4); !errors.Is(err, errStoreFull) {
		t.Fatalf("full store: %v", err)
	}
	// A spent nonce is still reported spent when the store is full.
	if fresh, err := s.spend(n1); fresh || err != nil {
		t.Fatal("spent nonce in a full store")
	}
}

func TestSpentStoreConcurrent(t *testing.T) {
	s, err := openSpentStore(filepath.Join(t.TempDir(), "s.db"), [32]byte{}, 1000, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	const workers = 32
	nonces := make([][]byte, 4)
	for i := range nonces {
		nonces[i] = make([]byte, 32)
		nonces[i][0] = byte(i)
	}
	var wins [4]atomic.Int32
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			n := w % len(nonces)
			fresh, err := s.spend(nonces[n])
			if err != nil {
				t.Error(err)
			}
			if fresh {
				wins[n].Add(1)
			}
		})
	}
	wg.Wait()
	for i := range wins {
		if wins[i].Load() != 1 {
			t.Fatalf("nonce %d spent %d times", i, wins[i].Load())
		}
	}
	if s.n.Load() != 4 {
		t.Fatalf("count %d", s.n.Load())
	}
}

func TestConfig(t *testing.T) {
	base := func() Config { return Config{PublicName: testName, KeyDir: t.TempDir()} }
	bad := []func(*Config){
		func(c *Config) { c.PublicName = "" },
		func(c *Config) { c.KeyDir = "" },
		func(c *Config) { c.Rotation = PublishAhead },
		func(c *Config) { c.Rotation = 100*time.Hour + time.Millisecond },
		func(c *Config) { c.PoWBits = -1 },
		func(c *Config) { c.PoWBits = MaxPoWBits + 1 },
		func(c *Config) { c.IssuancePerDay = -1 },
		func(c *Config) { c.BatchMax = MaxBatchLimit + 1 },
		func(c *Config) { c.SpentCap = -1 },
	}
	for i, mod := range bad {
		c := base()
		mod(&c)
		if err := c.setDefaults(); err == nil {
			t.Errorf("config %d accepted", i)
		}
	}
	c := base()
	if err := c.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if c.Rotation != DefaultRotation || c.BatchMax != DefaultBatchMax || c.SpentCap != DefaultSpentCap ||
		c.PoWBits != 0 || c.IssuancePerDay != 0 {
		t.Fatalf("defaults: %+v", c)
	}
}

// keyNotBefores lists the not-before of every key file in dir.
func keyFiles(t *testing.T, dir string) (keys []int64, stores int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if nb, ok := parseKeyFileName(e.Name()); ok {
			keys = append(keys, nb.Unix())
			fi, _ := e.Info()
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("%s has mode %v", e.Name(), fi.Mode().Perm())
			}
		}
		if strings.HasPrefix(e.Name(), spentPrefix) {
			stores++
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys, stores
}

func directoryOf(t *testing.T, b []byte) Directory {
	t.Helper()
	var d Directory
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func notBefores(d Directory) []int64 {
	var out []int64
	for _, k := range d.TokenKeys {
		out = append(out, k.NotBefore)
	}
	return out
}

func eq(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRotationSchedule(t *testing.T) {
	e := newTestEnv(t, nil)
	P := DefaultRotation
	T := func(n int) int64 { return testEpoch.Add(time.Duration(n) * P).Unix() }
	step := func(at time.Time, wantDir, wantMirror, wantFiles []int64) {
		t.Helper()
		e.clock.Set(at)
		if err := e.iss.Maintain(); err != nil {
			t.Fatal(err)
		}
		if got := notBefores(directoryOf(t, e.iss.DirectoryJSON())); !eq(got, wantDir) {
			t.Fatalf("at %v: directory %v, want %v", at.Sub(testEpoch), got, wantDir)
		}
		if got := notBefores(directoryOf(t, e.iss.MirrorDocument())); !eq(got, wantMirror) {
			t.Fatalf("at %v: mirror %v, want %v", at.Sub(testEpoch), got, wantMirror)
		}
		files, stores := keyFiles(t, e.cfg.KeyDir)
		if !eq(files, wantFiles) || stores != len(files) {
			t.Fatalf("at %v: files %v (%d stores), want %v", at.Sub(testEpoch), files, stores, wantFiles)
		}
		if len(e.iss.Challenges()) != len(wantDir) || len(wantDir) > MaxPublished {
			t.Fatal("challenges")
		}
		cur := e.iss.issuingKey(e.iss.st.Load(), e.clock.Now())
		if cur == nil || cur.notBefore.After(at) || !at.Before(cur.notBefore.Add(P)) {
			t.Fatal("issuing key")
		}
	}
	// Key 0 issues at once; key 1 exists for the mirror but is not published.
	step(testEpoch, []int64{T(0)}, []int64{T(1), T(0)}, []int64{T(0), T(1)})
	tok0 := e.token()
	step(testEpoch.Add(P-PublishAhead-time.Second), []int64{T(0)}, []int64{T(1), T(0)}, []int64{T(0), T(1)})
	// Key 1 is published two days ahead, first in the list.
	step(testEpoch.Add(P-PublishAhead), []int64{T(1), T(0)}, []int64{T(1), T(0)}, []int64{T(0), T(1)})
	// Key 1 issues; key 2 is made at once.
	step(testEpoch.Add(P), []int64{T(1), T(0)}, []int64{T(2), T(1), T(0)}, []int64{T(0), T(1), T(2)})
	if e.iss.issuingKey(e.iss.st.Load(), e.clock.Now()).notBefore.Unix() != T(1) {
		t.Fatal("key 1 does not issue")
	}
	// Three published: key 2 ahead, key 1 issuing, key 0 verifying.
	step(testEpoch.Add(2*P-PublishAhead), []int64{T(2), T(1), T(0)}, []int64{T(2), T(1), T(0)}, []int64{T(0), T(1), T(2)})
	e.clock.Set(testEpoch.Add(2*P - time.Second))
	if err := e.iss.Authenticate(context.Background(), tok0.AuthorizationValue()); err != nil {
		t.Fatalf("key 0 token refused before retirement: %v", err)
	}
	// Key 0 retires with its store; key 3 is made.
	step(testEpoch.Add(2*P), []int64{T(2), T(1)}, []int64{T(3), T(2), T(1)}, []int64{T(1), T(2), T(3)})
	if err := e.iss.Authenticate(context.Background(), tok0.AuthorizationValue()); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("retired key: %v", err)
	}
	// Restart keeps the schedule.
	e.reopen()
	step(testEpoch.Add(2*P+time.Hour), []int64{T(2), T(1)}, []int64{T(3), T(2), T(1)}, []int64{T(1), T(2), T(3)})

	// After a long outage every key has retired: the relay refuses to start until the operator
	// allows a key reset, then a new key issues at once.
	later := testEpoch.Add(10 * P)
	e.clock.Set(later)
	if err := e.iss.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(e.cfg); !errors.Is(err, ErrNoKeyFits) {
		t.Fatalf("start with no fitting key: %v", err)
	}
	e.cfg.AllowKeyReset = true
	e.iss = e.open()
	step(later, []int64{later.Unix()}, []int64{later.Add(P).Unix(), later.Unix()}, []int64{later.Unix(), later.Add(P).Unix()})

	// The mirror export reads the same document without changing the directory.
	doc, err := ExportMirror(e.cfg)
	if err != nil || string(doc) != string(e.iss.MirrorDocument()) {
		t.Fatalf("ExportMirror: %v", err)
	}
}

func TestOutageWithLiveKey(t *testing.T) {
	e := newTestEnv(t, nil)
	P := DefaultRotation
	// The relay is down from key 0's issuing period until after key 1's: key 2 was never made.
	// Key 1 still verifies, and a new key issues at once.
	at := testEpoch.Add(2*P + 12*time.Hour)
	e.clock.Set(at)
	e.reopen()
	d := notBefores(directoryOf(t, e.iss.DirectoryJSON()))
	if len(d) != 2 || d[0] != at.Unix() || d[1] != testEpoch.Add(P).Unix() {
		t.Fatalf("directory %v", d)
	}
	m := notBefores(directoryOf(t, e.iss.MirrorDocument()))
	if len(m) != 3 || m[0] != at.Add(P).Unix() {
		t.Fatalf("mirror %v", m)
	}
}

func TestUniqueTruncatedKeyID(t *testing.T) {
	keys := testKeys()
	var calls atomic.Int32
	seq := []*rsa.PrivateKey{keys[0], keys[0], keys[0], keys[1]}
	e := newTestEnv(t, func(c *Config) {
		c.GenerateKey = func() (*rsa.PrivateKey, error) {
			return seq[int(calls.Add(1))-1], nil
		}
	})
	if calls.Load() != 4 {
		t.Fatalf("%d keys generated, want 4", calls.Load())
	}
	ids := map[byte]bool{}
	for _, k := range e.iss.keys {
		ids[k.truncatedID()] = true
	}
	if len(ids) != 2 {
		t.Fatal("truncated ids collide")
	}
}

func TestBadKeyDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, keyFileName(testEpoch)), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{PublicName: testName, KeyDir: dir}); err == nil {
		t.Fatal("junk key accepted")
	}
	if _, err := ExportMirror(Config{PublicName: testName, KeyDir: t.TempDir()}); err == nil {
		t.Fatal("empty mirror exported")
	}
	// Leftovers of a crash are cleaned up: temp files and stores without keys.
	e := newTestEnv(t, nil)
	orphan := filepath.Join(e.cfg.KeyDir, spentPrefix+strings.Repeat("ab", 32)+spentSuffix)
	tmp := filepath.Join(e.cfg.KeyDir, tmpPrefix+"x")
	for _, p := range []string{orphan, tmp} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.reopen()
	for _, p := range []string{orphan, tmp} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s not removed", filepath.Base(p))
		}
	}
	if fi, err := os.Stat(e.cfg.KeyDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatal("key dir mode")
	}
}

func TestKeyDirLocked(t *testing.T) {
	e := newTestEnv(t, nil)
	cfg := e.cfg
	start := time.Now()
	if _, err := New(cfg); err == nil {
		t.Fatal("two issuers share a key dir")
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("slow")
	}
}

func TestRun(t *testing.T) {
	e := newTestEnv(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- e.iss.Run(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticate(t *testing.T) {
	e := newTestEnv(t, nil)
	ctx := context.Background()
	tok := e.token()
	v := tok.AuthorizationValue()
	if err := e.iss.Authenticate(ctx, v); err != nil {
		t.Fatal(err)
	}
	if err := e.iss.Authenticate(ctx, v); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("double spend: %v", err)
	}
	if e.counter("relay_privacypass_tokens_redeemed_total") != 1 || e.refused(reasonSpent) != 1 {
		t.Fatal("metrics")
	}

	// Spent stays spent across a restart.
	e.reopen()
	if err := e.iss.Authenticate(ctx, v); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("double spend after restart: %v", err)
	}

	bad := func(name string, tk *Token, reason string) {
		t.Helper()
		before := e.refused(reason)
		if err := e.iss.Authenticate(ctx, tk.AuthorizationValue()); !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatalf("%s: %v", name, err)
		}
		if e.refused(reason) != before+1 {
			t.Fatalf("%s: reason %s not counted", name, reason)
		}
	}
	t1 := *e.token()
	t1.Authenticator[0] ^= 0x40
	bad("bad signature", &t1, reasonBadSignature)
	t2 := *e.token()
	t2.KeyID[0] ^= 1
	bad("unknown key", &t2, reasonUnknownKey)
	t3 := *e.token()
	t3.ChallengeDigest[0] ^= 1
	bad("other challenge", &t3, reasonMalformed)
	for _, v := range []string{"", "Bearer x", "PrivateToken token=AAAA"} {
		if err := e.iss.Authenticate(ctx, v); !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatalf("%q: %v", v, err)
		}
	}

	// A token made for another relay name never verifies here.
	other := newTestEnv(t, func(c *Config) { c.PublicName = "other.example" })
	if err := e.iss.Authenticate(ctx, other.token().AuthorizationValue()); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatal("foreign token accepted")
	}

	ch := e.iss.Challenges()
	if len(ch) != 1 || !strings.HasPrefix(ch[0], `PrivateToken challenge="`) || !strings.Contains(ch[0], `", token-key="`) {
		t.Fatalf("challenges %q", ch)
	}
	ch[0] = "changed"
	if e.iss.Challenges()[0] == "changed" {
		t.Fatal("Challenges shares its slice")
	}

	// A closed Issuer answers unavailable, so clients keep their tokens.
	t4 := e.token()
	_ = e.iss.Close()
	if err := e.iss.Authenticate(ctx, t4.AuthorizationValue()); !errors.Is(err, auth.ErrUnavailable) {
		t.Fatalf("after close: %v", err)
	}
}

func TestAuthenticateConcurrent(t *testing.T) {
	e := newTestEnv(t, nil)
	tokens := []*Token{e.token(), e.token(), e.token()}
	var wins [3]atomic.Int32
	var wg sync.WaitGroup
	for w := range 30 {
		wg.Go(func() {
			n := w % 3
			err := e.iss.Authenticate(context.Background(), tokens[n].AuthorizationValue())
			switch {
			case err == nil:
				wins[n].Add(1)
			case !errors.Is(err, auth.ErrUnauthorized):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for i := range wins {
		if wins[i].Load() != 1 {
			t.Fatalf("token %d admitted %d tunnels", i, wins[i].Load())
		}
	}
}

func TestAuthenticateStoreFull(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.SpentCap = 1 })
	ctx := context.Background()
	t1, t2 := e.token(), e.token()
	if err := e.iss.Authenticate(ctx, t1.AuthorizationValue()); err != nil {
		t.Fatal(err)
	}
	if err := e.iss.Authenticate(ctx, t2.AuthorizationValue()); !errors.Is(err, auth.ErrUnavailable) {
		t.Fatalf("full store: %v", err)
	}
	if err := e.iss.Authenticate(ctx, t1.AuthorizationValue()); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("spent token in a full store: %v", err)
	}
}

func TestAuthenticateStoreClosed(t *testing.T) {
	e := newTestEnv(t, nil)
	tok := e.token()
	st := e.iss.st.Load()
	_ = e.iss.issuingKey(st, e.clock.Now()).store.close()
	if err := e.iss.Authenticate(context.Background(), tok.AuthorizationValue()); !errors.Is(err, auth.ErrUnavailable) {
		t.Fatalf("closed store: %v", err)
	}
}

func TestNewTokenRequestErrors(t *testing.T) {
	e := newTestEnv(t, nil)
	ik := e.issuerKey()
	if _, _, err := NewTokenRequest(ik, nil, strings.NewReader("short")); err == nil {
		t.Fatal("short randomness accepted")
	}
	_, p, err := NewTokenRequest(ik, TokenChallenge(testName), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Finalize(make([]byte, 10)); err == nil {
		t.Fatal("short signature accepted")
	}
	if _, err := p.Finalize(make([]byte, Nk)); err == nil {
		t.Fatal("zero signature accepted")
	}
	if len(p.Input()) != TokenInputSize {
		t.Fatal("input")
	}
}

// Between two Maintain runs requests still follow the schedule to the second.
func TestScheduleBetweenTicks(t *testing.T) {
	e := newTestEnv(t, nil)
	P := DefaultRotation
	ctx := context.Background()
	tok0 := e.token()
	// Key 1 issues from T1 without a Maintain run.
	e.clock.Set(testEpoch.Add(P))
	if k := e.iss.issuingKey(e.iss.st.Load(), e.clock.Now()); k == nil || !k.notBefore.Equal(testEpoch.Add(P)) {
		t.Fatal("key 1 does not issue at T1")
	}
	if e.issuerKey().NotBefore != testEpoch.Add(P).Unix() {
		t.Fatal("issuer key")
	}
	// Key 0 retires at T0+2P without a Maintain run.
	e.clock.Set(testEpoch.Add(2 * P))
	if err := e.iss.Authenticate(ctx, tok0.AuthorizationValue()); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("token of a retired key: %v", err)
	}
	// Key 1 has no successor yet (no Maintain run): nothing issues after T1+P until Maintain.
	if e.iss.issuingKey(e.iss.st.Load(), e.clock.Now()) != nil {
		t.Fatal("key 1 issues past its period")
	}
	if err := e.iss.Maintain(); err != nil {
		t.Fatal(err)
	}
	if e.iss.issuingKey(e.iss.st.Load(), e.clock.Now()) == nil {
		t.Fatal("no issuing key after Maintain")
	}
}
