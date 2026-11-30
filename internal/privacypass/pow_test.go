package privacypass

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/clientkey"
)

func solveHeader(t *testing.T, challenge string, bits int) string {
	t.Helper()
	c, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil {
		t.Fatal(err)
	}
	s, err := SolvePoW(context.Background(), c, bits, 0)
	if err != nil {
		t.Fatal(err)
	}
	return challenge + "." + b64url(s)
}

func TestPoW(t *testing.T) {
	p := newPoW(8, 100)
	now := testEpoch
	ch := p.challenge(now)
	if len(ch) != 96 {
		t.Fatalf("challenge is %d chars", len(ch))
	}
	h := solveHeader(t, ch, 8)
	c, s, err := ParsePoWHeader(h)
	if err != nil || LeadingZeroBits(PoWHash(c, s)) < 8 {
		t.Fatal("solution")
	}
	if err := p.verify(h, now.Add(PoWLifetime-time.Second)); err != nil {
		t.Fatalf("valid solution refused: %v", err)
	}
	if err := p.verify(h, now); !errors.Is(err, errPoW) {
		t.Fatal("reuse accepted")
	}

	// Expired.
	h2 := solveHeader(t, p.challenge(now), 8)
	if err := p.verify(h2, now.Add(PoWLifetime)); !errors.Is(err, errPoW) {
		t.Fatal("expired accepted")
	}

	// Challenge from another process key.
	other := newPoW(8, 100)
	if err := p.verify(solveHeader(t, other.challenge(now), 8), now); !errors.Is(err, errPoW) {
		t.Fatal("foreign HMAC accepted")
	}

	// Tampered expiry.
	raw, _ := base64.RawURLEncoding.DecodeString(p.challenge(now))
	raw[39]++
	if err := p.verify(solveHeader(t, b64url(raw), 8), now); !errors.Is(err, errPoW) {
		t.Fatal("tampered expiry accepted")
	}

	// Insufficient work: find a solution that has fewer than 8 zero bits.
	ch3 := p.challenge(now)
	c3, _ := base64.RawURLEncoding.DecodeString(ch3)
	var weak []byte
	for i := uint64(0); ; i++ {
		s := []byte{0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)}
		if LeadingZeroBits(PoWHash(c3, s)) < 8 {
			weak = s
			break
		}
	}
	if err := p.verify(ch3+"."+b64url(weak), now); !errors.Is(err, errPoW) {
		t.Fatal("weak solution accepted")
	}
	// The failed try did not use up the challenge.
	if err := p.verify(solveHeader(t, ch3, 8), now); err != nil {
		t.Fatalf("challenge used up by a failed try: %v", err)
	}
}

func TestPoWUsedTableBounded(t *testing.T) {
	p := newPoW(0, 2)
	now := testEpoch
	for range 2 {
		if err := p.verify(solveHeader(t, p.challenge(now), 0), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.verify(solveHeader(t, p.challenge(now), 0), now); !errors.Is(err, errPoWBusy) {
		t.Fatalf("full table: %v", err)
	}
	// Once the used challenges expire there is room again.
	later := now.Add(PoWLifetime)
	if err := p.verify(solveHeader(t, p.challenge(later), 0), later); err != nil {
		t.Fatal(err)
	}
	p.prune(later.Add(PoWLifetime))
	if len(p.used) != 0 {
		t.Fatal("prune")
	}
}

func TestParsePoWHeader(t *testing.T) {
	ch := strings.Repeat("A", 96)
	sol := strings.Repeat("A", 10) + "E"
	if _, _, err := ParsePoWHeader(ch + "." + sol); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{
		"", ".", ch, ch + ".", ch + "." + sol + ".", ch + "=." + sol, ch[1:] + "." + sol,
		ch + "." + sol[1:], ch + "." + strings.Repeat("A", 10) + "B", // non-canonical last char
		strings.Repeat("+", 96) + "." + sol, ch + " ." + sol, strings.Repeat("A", 300),
	} {
		if _, _, err := ParsePoWHeader(v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestLeadingZeroBits(t *testing.T) {
	for _, c := range []struct {
		b    []byte
		want int
	}{
		{[]byte{0x80}, 0}, {[]byte{0x01}, 7}, {[]byte{0, 0x40}, 9}, {[]byte{0, 0}, 16}, {nil, 0},
	} {
		if got := LeadingZeroBits(c.b); got != c.want {
			t.Errorf("%x: %d, want %d", c.b, got, c.want)
		}
	}
}

func TestSolvePoWCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SolvePoW(ctx, make([]byte, PoWChallengeSize), 256, 0); err == nil {
		t.Fatal("not cancelled")
	}
	// The first check is at the start, wherever that is, not at the next multiple of 65536.
	if _, err := SolvePoW(ctx, make([]byte, PoWChallengeSize), 1, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("not cancelled at an unaligned start: %v", err)
	}
	// More bits than the hash has would never finish.
	for _, b := range []int{-1, 257} {
		if _, err := SolvePoW(context.Background(), make([]byte, PoWChallengeSize), b, 0); err == nil {
			t.Fatalf("bits %d accepted", b)
		}
	}
	// Solving wraps around the top of the solution space.
	sol, err := SolvePoW(context.Background(), make([]byte, PoWChallengeSize), 4, ^uint64(0)-2)
	if err != nil || LeadingZeroBits(PoWHash(make([]byte, PoWChallengeSize), sol)) < 4 {
		t.Fatalf("wrap: %v", err)
	}
}

func FuzzPoWHeader(f *testing.F) {
	p := newPoW(1, 1000)
	f.Add(p.challenge(testEpoch) + ".AAAAAAAAAAA")
	f.Add("x.y")
	f.Add("")
	f.Fuzz(func(t *testing.T, v string) {
		c, s, err := ParsePoWHeader(v)
		if err == nil && (len(c) != PoWChallengeSize || len(s) != PoWSolutionSize ||
			b64url(c)+"."+b64url(s) != v) {
			t.Fatal("parse is not canonical")
		}
		// verify must never accept a value it did not issue.
		if p.verify(v, testEpoch) == nil {
			raw, _, _ := ParsePoWHeader(v)
			if string(p.mac(raw[:40])) != string(raw[40:]) {
				t.Fatal("accepted a forged challenge")
			}
		}
	})
}

func TestLimiter(t *testing.T) {
	l := newLimiter(10, 2)
	k1, k2, k3 := clientkey.Key{1}, clientkey.Key{2}, clientkey.Key{3}
	now := testEpoch.Add(30 * time.Minute) // half past the hour
	take := func(k clientkey.Key, n int, at time.Time) (bool, time.Duration) {
		t.Helper()
		ok, retry, err := l.take(k, n, at)
		if err != nil {
			t.Fatal(err)
		}
		return ok, retry
	}
	if ok, _ := take(k1, 6, now); !ok {
		t.Fatal("first take")
	}
	if ok, _ := take(k1, 4, now.Add(2*time.Hour)); !ok {
		t.Fatal("second take")
	}
	// 10 used; one more waits until the first hour leaves the window, 23.5 hours later.
	ok, retry := take(k1, 1, now.Add(2*time.Hour))
	if ok || retry != 23*time.Hour+30*time.Minute-2*time.Hour {
		t.Fatalf("over limit: %v %v", ok, retry)
	}
	// 7 more need both buckets gone.
	if ok, retry := take(k1, 7, now.Add(2*time.Hour)); ok || retry != 23*time.Hour+30*time.Minute {
		t.Fatalf("over limit: %v %v", ok, retry)
	}
	// More than the limit at once never fits.
	if ok, retry := take(k1, 11, now); ok || retry != 24*time.Hour {
		t.Fatalf("too big: %v %v", ok, retry)
	}
	// A day later everything is free.
	if ok, _ := take(k1, 10, now.Add(26*time.Hour)); !ok {
		t.Fatal("after a day")
	}
	// Other clients have their own budget; the table holds two.
	if ok, _ := take(k2, 10, now); !ok {
		t.Fatal("k2")
	}
	if _, _, err := l.take(k3, 1, now); !errors.Is(err, errLimitBusy) {
		t.Fatalf("full table: %v", err)
	}
	// Once k2's tokens leave the window its entry is pruned and k3 fits.
	if ok, _ := take(k3, 1, now.Add(48*time.Hour)); !ok {
		t.Fatal("k3 after prune")
	}
	l.prune(now.Add(100 * time.Hour))
	if len(l.m) != 0 {
		t.Fatal("prune")
	}
	// A request over the whole limit is refused without taking a table entry.
	if ok, retry, err := l.take(k1, 11, now); ok || err != nil || retry != 24*time.Hour || len(l.m) != 0 {
		t.Fatal("over the whole limit")
	}
}

// Near and before the Unix epoch the window reaches negative hours; the buckets must stay in
// range.
func TestLimiterNearEpoch(t *testing.T) {
	l := newLimiter(10, 4)
	for _, at := range []time.Time{time.Unix(0, 0), time.Unix(5*3600+1, 0), time.Unix(-1, 0), time.Unix(-30*3600-7, 0)} {
		k := clientkey.Key{byte(at.Unix())}
		for range 2 {
			if ok, _, err := l.take(k, 5, at); !ok || err != nil {
				t.Fatalf("at %d: %v", at.Unix(), err)
			}
		}
		if ok, retry, _ := l.take(k, 1, at); ok || retry <= 0 || retry > 24*time.Hour {
			t.Fatalf("at %d: over limit %v %v", at.Unix(), ok, retry)
		}
		if ok, _ := l.check(k, 1, at.Add(25*time.Hour)); !ok {
			t.Fatalf("at %d: a day later", at.Unix())
		}
	}
	if hourOf(time.Unix(-1, 0)) != -1 || hourOf(time.Unix(-3600, 0)) != -1 || hourOf(time.Unix(3599, 0)) != 0 {
		t.Fatal("hourOf")
	}
	for _, h := range []int64{-25, -24, -1, 0, 23, 24} {
		if b := bucket(h); b < 0 || b >= 24 {
			t.Fatalf("bucket(%d) = %d", h, b)
		}
	}
}
