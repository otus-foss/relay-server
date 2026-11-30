package privacypass

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/bits"
	"strings"
	"sync"
	"time"
)

// Proof of work, Otus extension (docs/protocol.md, "Proof of work").
//
// A challenge is 72 bytes:
//
//	random (32) || expiry (8, unix seconds, big endian) || HMAC-SHA256(key, random || expiry) (32)
//
// sent base64url without padding. A solution is 8 bytes such that
//
//	SHA-256(challenge (the 72 raw bytes) || solution (the 8 raw bytes))
//
// starts with `bits` zero bits, counting from the most significant bit of the first byte. The
// client sends "Otus-PoW: <challenge base64url>.<solution base64url>", both without padding.
const (
	// PoWHeader is the request header that carries a solved challenge.
	PoWHeader = "Otus-PoW"
	// PoWChallengeSize is the decoded size of a challenge.
	PoWChallengeSize = 32 + 8 + 32
	// PoWSolutionSize is the decoded size of a solution.
	PoWSolutionSize = 8
	// PoWLifetime is how long a challenge stays valid.
	PoWLifetime = 5 * time.Minute
	// MaxPoWBits is the most work the relay can ask for.
	MaxPoWBits = 40
	// DefaultPoWBits is the default difficulty.
	DefaultPoWBits = 22
)

var (
	errPoW     = errors.New("privacypass: proof of work missing or invalid")
	errPoWBusy = errors.New("privacypass: proof of work table full")
)

// pow issues and checks proof-of-work challenges. Challenges are stateless (the HMAC proves the
// relay made them); used challenges are remembered until they expire.
type pow struct {
	bits int
	key  [32]byte
	max  int

	mu   sync.Mutex
	used map[[32]byte]int64 // random part -> expiry
}

func newPoW(bitCount, maxUsed int) *pow {
	p := &pow{bits: bitCount, max: maxUsed, used: map[[32]byte]int64{}}
	if _, err := rand.Read(p.key[:]); err != nil {
		panic("privacypass: no randomness")
	}
	return p
}

// challenge returns a new challenge, encoded for the JSON response.
func (p *pow) challenge(now time.Time) string {
	var c [PoWChallengeSize]byte
	if _, err := rand.Read(c[:32]); err != nil {
		panic("privacypass: no randomness")
	}
	binary.BigEndian.PutUint64(c[32:40], uint64(now.Add(PoWLifetime).Unix())) //nolint:gosec // unix time after 1970
	copy(c[40:], p.mac(c[:40]))
	return base64.RawURLEncoding.EncodeToString(c[:])
}

func (p *pow) mac(b []byte) []byte {
	m := hmac.New(sha256.New, p.key[:])
	m.Write(b)
	return m.Sum(nil)
}

// ParsePoWHeader splits an Otus-PoW header value into the raw challenge and solution.
func ParsePoWHeader(v string) (challenge, solution []byte, err error) {
	if len(v) > 256 {
		return nil, nil, errPoW
	}
	cs, ss, ok := strings.Cut(v, ".")
	if !ok {
		return nil, nil, errPoW
	}
	enc := base64.RawURLEncoding.Strict()
	if len(cs) != enc.EncodedLen(PoWChallengeSize) || len(ss) != enc.EncodedLen(PoWSolutionSize) {
		return nil, nil, errPoW
	}
	challenge, err = enc.DecodeString(cs)
	if err != nil || len(challenge) != PoWChallengeSize {
		return nil, nil, errPoW
	}
	solution, err = enc.DecodeString(ss)
	if err != nil || len(solution) != PoWSolutionSize {
		return nil, nil, errPoW
	}
	return challenge, solution, nil
}

// verify checks one Otus-PoW header value and marks its challenge used. It returns errPoW for any
// bad or reused value and errPoWBusy when the used table is full.
func (p *pow) verify(v string, now time.Time) error {
	c, s, err := ParsePoWHeader(v)
	if err != nil {
		return err
	}
	if !hmac.Equal(c[40:], p.mac(c[:40])) {
		return errPoW
	}
	expiry := int64(binary.BigEndian.Uint64(c[32:40])) //nolint:gosec // HMAC-checked value we wrote
	if now.Unix() >= expiry {
		return errPoW
	}
	if LeadingZeroBits(PoWHash(c, s)) < p.bits {
		return errPoW
	}
	var id [32]byte
	copy(id[:], c[:32])
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, dup := p.used[id]; dup {
		return errPoW
	}
	if len(p.used) >= p.max {
		p.pruneLocked(now)
		if len(p.used) >= p.max {
			return errPoWBusy
		}
	}
	p.used[id] = expiry
	return nil
}

func (p *pow) prune(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked(now)
}

func (p *pow) pruneLocked(now time.Time) {
	t := now.Unix()
	for id, exp := range p.used {
		if t >= exp {
			delete(p.used, id)
		}
	}
}

// PoWHash returns SHA-256(challenge || solution) over the raw bytes.
func PoWHash(challenge, solution []byte) []byte {
	h := sha256.New()
	h.Write(challenge)
	h.Write(solution)
	return h.Sum(nil)
}

// LeadingZeroBits counts the zero bits at the start of b, most significant bit first.
func LeadingZeroBits(b []byte) int {
	n := 0
	for _, c := range b {
		if c != 0 {
			return n + bits.LeadingZeros8(c)
		}
		n += 8
	}
	return n
}

// SolvePoW finds a solution for a raw challenge with the given difficulty, trying solutions from
// start upward (wrapping around). It checks ctx before the first attempt and every 65536 attempts
// after it. bitCount must be between 0 and 256.
func SolvePoW(ctx context.Context, challenge []byte, bitCount int, start uint64) ([]byte, error) {
	if bitCount < 0 || bitCount > 8*sha256.Size {
		return nil, errors.New("privacypass: proof-of-work bits out of range")
	}
	buf := make([]byte, len(challenge)+PoWSolutionSize)
	copy(buf, challenge)
	sol := buf[len(challenge):]
	for i := start; ; i++ {
		if (i-start)&0xffff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		binary.BigEndian.PutUint64(sol, i)
		h := sha256.Sum256(buf)
		if LeadingZeroBits(h[:]) >= bitCount {
			return append([]byte(nil), sol...), nil
		}
	}
}
