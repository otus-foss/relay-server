package privacypass

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/metrics"
	"github.com/otus-foss/relay-server/internal/privacypass/pptest"
)

// testEpoch is a fixed start time for schedule tests: 2025-12-01T00:00:00Z.
var testEpoch = time.Unix(1764547200, 0)

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// testKeys are the fixed test keys.
func testKeys() []*rsa.PrivateKey { return pptest.Keys() }

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

const testName = "relay.otusfoss.com"

type testEnv struct {
	t     *testing.T
	iss   *Issuer
	cfg   Config
	clock *fakeClock
	pool  *pptest.Generator
	reg   *metrics.Registry
}

// newTestEnv makes an Issuer in a temporary key dir at testEpoch, with proof of work at 4 bits.
func newTestEnv(t *testing.T, mod func(*Config)) *testEnv {
	t.Helper()
	e := &testEnv{t: t, clock: &fakeClock{now: testEpoch}, pool: &pptest.Generator{}, reg: metrics.NewRegistry()}
	e.cfg = Config{
		PublicName:     testName,
		KeyDir:         filepath.Join(t.TempDir(), "keys"),
		PoWBits:        4,
		IssuancePerDay: 1000,
		Now:            e.clock.Now,
		Metrics:        e.reg,
		GenerateKey:    e.pool.Generate,
	}
	if mod != nil {
		mod(&e.cfg)
	}
	e.iss = e.open()
	return e
}

func (e *testEnv) open() *Issuer {
	e.t.Helper()
	iss, err := New(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = iss.Close() })
	return iss
}

// reopen closes the Issuer and opens a new one on the same key dir, as a restart does.
func (e *testEnv) reopen() {
	e.t.Helper()
	if err := e.iss.Close(); err != nil {
		e.t.Fatal(err)
	}
	e.iss = e.open()
}

// issuerKey returns the issuing key as a client sees it.
func (e *testEnv) issuerKey() *IssuerKey {
	e.t.Helper()
	k := e.iss.issuingKey(e.iss.st.Load(), e.clock.Now())
	if k == nil {
		e.t.Fatal("no issuing key")
	}
	ik, err := ParseIssuerKey(b64url(k.spki), k.notBefore.Unix())
	if err != nil {
		e.t.Fatal(err)
	}
	return ik
}

// token issues one token directly, without HTTP.
func (e *testEnv) token() *Token {
	e.t.Helper()
	ik := e.issuerKey()
	req, p, err := NewTokenRequest(ik, TokenChallenge(e.cfg.PublicName), rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	sig, err := e.iss.issuingKey(e.iss.st.Load(), e.clock.Now()).signer.BlindSign(req.BlindedMsg[:])
	if err != nil {
		e.t.Fatal(err)
	}
	tok, err := p.Finalize(sig)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *testEnv) counter(name string) uint64 {
	return e.reg.Counter(name, "").Value()
}

func (e *testEnv) refused(reason string) uint64 {
	return e.reg.CounterWith("relay_privacypass_refused_total", "", "reason", reason).Value()
}

func mustSPKI(t *testing.T, k *rsa.PrivateKey) []byte {
	t.Helper()
	b, err := MarshalSPKI(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
