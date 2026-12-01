package privacypass

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otus-foss/relay-server/internal/clientkey"
	"github.com/otus-foss/relay-server/internal/metrics"
)

// Paths of the issuer endpoints.
const (
	DirectoryPath    = "/.well-known/private-token-issuer-directory"
	TokenRequestPath = "/token-request"
	BatchPath        = "/v1/token-batch"
	PoWPath          = "/v1/pow-challenge"
)

// Defaults for the remaining Config fields.
const (
	DefaultBatchMax    = 100
	DefaultPoWUsedSize = 1 << 20
	// MaxIssuancePerDay is the largest IssuancePerDay. It keeps hourly counts within uint32.
	MaxIssuancePerDay = 1 << 30
	// maintainEvery is how often Run checks the key schedule.
	maintainEvery = time.Minute
)

// Config configures an Issuer. Zero values of PoWBits and IssuancePerDay mean off and unlimited,
// as the matching environment variables do; the other zero values take the defaults above.
type Config struct {
	// PublicName is the relay's public host name (RELAY_PUBLIC_NAME). It is the issuer_name and
	// the origin_info of the fixed TokenChallenge.
	PublicName string
	// KeyDir holds the issuer keys and spent-nonce stores (RELAY_KEY_DIR). Only one relay may
	// use a directory: New locks it (KeyDir/.lock) and fails when another Issuer holds it.
	KeyDir string
	// Rotation is the rotation period P (RELAY_KEY_ROTATION). It must be longer than
	// PublishAhead. Zero means DefaultRotation.
	Rotation time.Duration
	// PoWBits is the proof-of-work difficulty (RELAY_POW_BITS). Zero turns proof of work off.
	PoWBits int
	// IssuancePerDay is the token limit per client per rolling 24 hours
	// (RELAY_ISSUANCE_PER_DAY). Zero means unlimited.
	IssuancePerDay int
	// BatchMax is otus-batch-max, at most MaxBatchLimit. Zero means DefaultBatchMax.
	BatchMax int
	// SpentCap is the most spent nonces one key may record. Zero means DefaultSpentCap.
	SpentCap int64
	// LimitTableSize is the most client keys the issuance limiter tracks. Zero means
	// DefaultLimitTableSize.
	LimitTableSize int
	// PoWUsedSize is the most used proof-of-work challenges remembered at once. Zero means
	// DefaultPoWUsedSize.
	PoWUsedSize int
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time
	// Logger receives errors and key events, never token data or client addresses. Nil
	// discards them.
	Logger *slog.Logger
	// Metrics receives the counters. Nil means metrics.Default.
	Metrics *metrics.Registry

	// AllowMissingSpentStore lets the Issuer start when a key's spent-nonce store is missing,
	// making a new empty store. Every token spent under that key before is then accepted once
	// more. Off by default: a missing store is a startup error (ErrSpentStoreMissing), and the
	// operator should rather remove the key file (its tokens stop working) than set this. It
	// applies only to the Maintain run inside New: later runs treat a missing store as an error.
	AllowMissingSpentStore bool
	// AllowKeyReset lets the Issuer start over when no key on disk fits the current time: every
	// key has retired (an outage longer than the verify window, or the clock jumped forward) or
	// starts more than a rotation period ahead (the clock jumped back). Retired keys are then
	// deleted and a new key issues at once. Off by default: Maintain refuses to change any key and
	// New fails with ErrNoKeyFits, so one run with a wrong clock cannot destroy the keys and spent
	// stores. It applies only to the Maintain run inside New, so a clock that jumps while the
	// relay runs never resets the keys.
	AllowKeyReset bool

	// GenerateKey makes new issuer keys. Nil means RSA-2048 with e=65537 from crypto/rand.
	// Tests may supply fixed keys (see package pptest).
	GenerateKey func() (*rsa.PrivateKey, error)
}

func (c *Config) setDefaults() error {
	if !validName(c.PublicName) {
		return errors.New("privacypass: public name must be a host name")
	}
	if c.KeyDir == "" {
		return errors.New("privacypass: key dir is required")
	}
	if c.Rotation == 0 {
		c.Rotation = DefaultRotation
	}
	if c.Rotation <= PublishAhead || c.Rotation%time.Second != 0 {
		return fmt.Errorf("privacypass: rotation must be whole seconds and longer than %v", PublishAhead)
	}
	if c.PoWBits < 0 || c.PoWBits > MaxPoWBits {
		return fmt.Errorf("privacypass: proof-of-work bits must be between 0 and %d", MaxPoWBits)
	}
	if c.IssuancePerDay < 0 || c.IssuancePerDay > MaxIssuancePerDay {
		return fmt.Errorf("privacypass: issuance limit must be between 0 and %d", MaxIssuancePerDay)
	}
	if c.BatchMax == 0 {
		c.BatchMax = DefaultBatchMax
	}
	if c.BatchMax < 1 || c.BatchMax > MaxBatchLimit {
		return fmt.Errorf("privacypass: batch max must be between 1 and %d", MaxBatchLimit)
	}
	if c.SpentCap == 0 {
		c.SpentCap = DefaultSpentCap
	}
	if c.LimitTableSize == 0 {
		c.LimitTableSize = DefaultLimitTableSize
	}
	if c.PoWUsedSize == 0 {
		c.PoWUsedSize = DefaultPoWUsedSize
	}
	if c.SpentCap < 0 || c.LimitTableSize < 0 || c.PoWUsedSize < 0 {
		return errors.New("privacypass: table sizes must not be negative")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	if c.Metrics == nil {
		c.Metrics = metrics.Default
	}
	if c.GenerateKey == nil {
		c.GenerateKey = generateRSAKey
	}
	return nil
}

// Issuer is the relay's Privacy Pass issuer and origin. It serves the issuance endpoints
// (Handler), checks tokens on CONNECT (Authenticate, Challenges), and rotates its keys (Run).
type Issuer struct {
	cfg             Config
	sched           schedule
	challenge       []byte
	challengeDigest [32]byte
	keyer           *clientkey.Keyer
	pow             *pow
	limit           *limiter
	m               issuerMetrics
	handler         http.Handler

	mu   sync.Mutex // serializes Maintain, MirrorDocument and Close
	keys []*key     // every key on disk with an open store, oldest first
	// mirrorFile is the content of MirrorFileName as last written or read, nil if unknown.
	mirrorFile []byte
	lock       *os.File // holds the key dir lock until Close
	closed     bool     // set by Close; nothing opens or changes keys afterwards
	st         atomic.Pointer[state]
}

// state is an immutable snapshot of the keys, swapped on every Maintain. Requests pick their key
// from live at their own time, so a key starts issuing, stops verifying and retires exactly on
// schedule even between two Maintain runs.
type state struct {
	live       []*key // keys that have not retired and have an open store, oldest first
	directory  []byte
	challenges []string
	closed     bool // the Issuer is closed: requests get 503 and ErrUnavailable
}

// issuingKey returns the key that issues at now, or nil.
func (i *Issuer) issuingKey(st *state, now time.Time) *key {
	return i.sched.issuing(st.live, now)
}

// verifyingKey returns the key with token_key_id id if tokens under it are accepted at now: from
// when it is published until it retires.
func (i *Issuer) verifyingKey(st *state, id [32]byte, now time.Time) *key {
	for _, k := range st.live {
		if k.id == id && !now.Before(i.sched.publishedAt(k)) && now.Before(i.sched.retiresAt(k)) {
			return k
		}
	}
	return nil
}

type issuerMetrics struct {
	issued, redeemed *metrics.Counter
	reg              *metrics.Registry
}

// Refusal reasons for the refused counter. Fixed strings only.
const (
	reasonMalformed    = "redeem_malformed"
	reasonUnknownKey   = "redeem_unknown_key"
	reasonBadSignature = "redeem_bad_signature"
	reasonSpent        = "redeem_spent"
	reasonUnavailable  = "redeem_unavailable"
	reasonBadRequest   = "issue_bad_request"
	reasonPoW          = "issue_pow"
	reasonLimit        = "issue_limit"
	reasonBusy         = "issue_unavailable"
	reasonExhausted    = "issue_key_exhausted"
)

func (m issuerMetrics) refuse(reason string) {
	m.reg.CounterWith("relay_privacypass_refused_total",
		"Privacy Pass issuance and redemption requests refused, by reason.", "reason", reason).Inc()
}

// errDirLocked is returned by New when another Issuer holds the key dir.
var errDirLocked = errors.New("privacypass: another relay is using RELAY_KEY_DIR")

// lockFileName is the lock file in the key dir. New holds an exclusive flock(2) on it until Close.
const lockFileName = ".lock"

// lockKeyDir opens and locks the key dir's lock file. It is the first thing New does in the key
// dir, so a second Issuer fails before it changes anything there.
func lockKeyDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, lockFileName), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // the configured key dir
	if err != nil {
		return nil, fmt.Errorf("privacypass: key dir lock: %w", err)
	}
	if err := tryLock(f); err != nil {
		_ = f.Close()
		if errors.Is(err, errDirLocked) {
			return nil, fmt.Errorf("%w (%s)", errDirLocked, dir)
		}
		return nil, fmt.Errorf("privacypass: key dir lock: %w", err)
	}
	return f, nil
}

// New locks cfg.KeyDir, loads or creates the keys in it, brings the schedule up to date and opens
// the spent-nonce stores. It fails when another Issuer, in this process or another, uses the
// directory. Call Run to keep the schedule going and Close when done.
func New(cfg Config) (*Issuer, error) {
	if err := cfg.setDefaults(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.KeyDir, 0o700); err != nil {
		return nil, fmt.Errorf("privacypass: key dir: %w", err)
	}
	lock, err := lockKeyDir(cfg.KeyDir)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(cfg.KeyDir); err == nil && fi.Mode().Perm()&0o077 != 0 {
		cfg.Logger.Warn("privacypass: key dir is accessible to group or others; restrict it to the relay user (chmod 700)",
			"mode", fmt.Sprintf("%#o", fi.Mode().Perm()))
	}
	ch := TokenChallenge(cfg.PublicName)
	i := &Issuer{
		cfg:             cfg,
		lock:            lock,
		sched:           schedule{period: cfg.Rotation},
		challenge:       ch,
		challengeDigest: sha256.Sum256(ch),
		keyer:           clientkey.New(),
		pow:             newPoW(cfg.PoWBits, cfg.PoWUsedSize),
		m: issuerMetrics{
			issued:   cfg.Metrics.Counter("relay_privacypass_tokens_issued_total", "Privacy Pass tokens issued."),
			redeemed: cfg.Metrics.Counter("relay_privacypass_tokens_redeemed_total", "Privacy Pass tokens redeemed."),
			reg:      cfg.Metrics,
		},
	}
	if cfg.IssuancePerDay > 0 {
		i.limit = newLimiter(cfg.IssuancePerDay, cfg.LimitTableSize)
	}
	i.handler = i.newHandler()
	removeTempFiles(cfg.KeyDir)
	keys, err := loadKeys(cfg.KeyDir, false)
	if err != nil {
		_ = i.Close()
		return nil, fmt.Errorf("privacypass: load keys: %w", err)
	}
	i.keys = keys
	removeOrphanStores(cfg.KeyDir, keys)
	if err := i.Maintain(); err != nil {
		_ = i.Close()
		return nil, err
	}
	// The recovery settings are for this start only.
	i.mu.Lock()
	i.cfg.AllowKeyReset = false
	i.cfg.AllowMissingSpentStore = false
	i.mu.Unlock()
	return i, nil
}

// Run checks the key schedule every minute until ctx ends. Errors are logged; a failed check is
// retried on the next tick. Close may be called before or after Run returns: once the Issuer is
// closed, the remaining ticks do nothing.
func (i *Issuer) Run(ctx context.Context) error {
	t := time.NewTicker(maintainEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := i.Maintain(); err != nil {
				i.cfg.Logger.Error("privacypass: key maintenance failed", "err", err)
			}
		}
	}
}

// Errors New and Maintain return for the two cases Config.AllowKeyReset and
// Config.AllowMissingSpentStore recover from. Their text names no setting, so a caller can add
// the name its operator knows (the relay's environment variables); match them with errors.Is.
var (
	// ErrNoKeyFits means no key on disk fits the current time and a key reset is not allowed.
	ErrNoKeyFits = errors.New("privacypass: no key in the key dir fits the current time (every key " +
		"has retired, or starts more than a rotation period ahead): the clock may be wrong or the relay " +
		"was down longer than the verify window; keys are left alone")
	// ErrSpentStoreMissing means a live key has no spent-nonce store and a missing store is not
	// allowed. The wrapping error names the key and store files.
	ErrSpentStoreMissing = errors.New("privacypass: a key has no spent-nonce store, so the tokens " +
		"spent under it would be accepted again")
)

// Maintain brings the keys up to date with the schedule at the current time: it retires keys past
// their verify window (deleting them and their stores), makes an issuing key if there is none,
// makes the next key as soon as the current one issues, and republishes the directory. Run calls
// it every minute.
//
// When keys exist but none fits the current time, it changes nothing and returns ErrNoKeyFits,
// unless Config.AllowKeyReset is set, which only the run inside New sees. Keys starting more than
// one period ahead are ignored (and logged once each). After Close it does nothing.
func (i *Issuer) Maintain() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil
	}
	now := i.now()
	i.pow.prune(now)
	if i.limit != nil {
		i.limit.prune(now)
	}

	// A wrong clock must not retire every key at once, nor bury them under keys made for it.
	// The last snapshot stays: requests check their own time against it.
	if len(i.keys) > 0 && len(i.sched.live(i.keys, now)) == 0 && !i.cfg.AllowKeyReset {
		return ErrNoKeyFits
	}
	for _, k := range i.keys {
		if i.sched.tooFarAhead(k, now) && !k.warnedAhead {
			k.warnedAhead = true
			i.cfg.Logger.Warn("privacypass: ignoring a key that starts more than a rotation period ahead; "+
				"it was made under a wrong clock and can be deleted", "not_before", k.notBefore.Unix())
		}
	}

	// Take retiring keys out of the snapshot before closing their stores.
	i.publish(now)

	// Retire.
	var kept []*key
	for _, k := range i.keys {
		if now.Before(i.sched.retiresAt(k)) {
			kept = append(kept, k)
			continue
		}
		if err := i.retire(k); err != nil {
			// Keep it out of the snapshot anyway; deletion is retried on the next run.
			i.cfg.Logger.Error("privacypass: retiring key failed", "err", err)
			kept = append(kept, k)
		}
	}
	i.keys = kept
	live := i.sched.live(i.keys, now)

	// An issuing key: normally made a period ahead; after a long outage, now.
	cur := i.sched.issuing(live, now)
	if cur == nil {
		k, err := i.addKey(now)
		if err != nil {
			i.publish(now)
			return err
		}
		cur = k
		i.cfg.Logger.Warn("privacypass: made an issuing key without publishing it ahead; update the key mirror")
		live = i.sched.live(i.keys, now)
	}

	// The next key, made as soon as the current one issues so the operator can put it in the
	// mirror well before the directory names it. It is needed unless a later key starts by the
	// end of the current key's issuing period. How many keys are live does not matter: listed
	// keeps the directory and the mirror at MaxPublished.
	end := cur.notBefore.Add(i.cfg.Rotation)
	hasNext := false
	for _, k := range live {
		if k.notBefore.After(cur.notBefore) && !k.notBefore.After(end) {
			hasNext = true
		}
	}
	if !hasNext {
		if _, err := i.addKey(end); err != nil {
			i.publish(now)
			return err
		}
	}

	if err := i.openStores(now); err != nil {
		i.publish(now)
		return err
	}
	i.publish(now)
	i.writeMirror(now)
	return nil
}

// writeMirror writes the key mirror document to MirrorFileName in the key dir when it differs
// from the file there. A failure is logged and retried on the next run: the file is a
// convenience for the operator, the relay does not read it.
func (i *Issuer) writeMirror(now time.Time) {
	doc := mirrorJSON(i.sched, i.keys, now, i.cfg.BatchMax)
	path := filepath.Join(i.cfg.KeyDir, MirrorFileName)
	if i.mirrorFile == nil {
		if b, err := os.ReadFile(path); err == nil { //nolint:gosec // a fixed name in the configured key dir
			i.mirrorFile = b
		}
	}
	if bytes.Equal(doc, i.mirrorFile) {
		return
	}
	if err := writeFileReplace(path, doc, mirrorFileMode); err != nil {
		i.mirrorFile = nil
		i.cfg.Logger.Error("privacypass: writing the key mirror file failed", "err", err)
		return
	}
	i.mirrorFile = doc
	i.cfg.Logger.Info("privacypass: wrote the key mirror file; publish it at the mirror URL")
}

func (i *Issuer) now() time.Time { return i.cfg.Now().Truncate(time.Second) }

// addKey makes, saves and loads a key that starts issuing at notBefore. Its truncated key id
// differs from those of the other keys (RFC 9578 section 6.5).
func (i *Issuer) addKey(notBefore time.Time) (*key, error) {
	notBefore = notBefore.Truncate(time.Second)
	var k *key
	for attempt := 0; ; attempt++ {
		if attempt == 16 {
			return nil, errors.New("privacypass: cannot make a key with a unique truncated id")
		}
		priv, err := i.cfg.GenerateKey()
		if err != nil {
			return nil, fmt.Errorf("privacypass: generate key: %w", err)
		}
		k, err = newKey(priv, notBefore, filepath.Join(i.cfg.KeyDir, keyFileName(notBefore)))
		if err != nil {
			return nil, fmt.Errorf("privacypass: generate key: %w", err)
		}
		if !i.truncatedIDTaken(k.truncatedID()) {
			break
		}
	}
	pemBytes, err := encodeKeyPEM(k.priv)
	if err != nil {
		return nil, err
	}
	// The store first: a key file must never exist without its store (see openStores).
	spent := k.spentPath(i.cfg.KeyDir)
	st, err := openSpentStore(spent, k.id, i.cfg.SpentCap, true)
	if err != nil {
		return nil, fmt.Errorf("privacypass: %w", err)
	}
	if err := writeFileNoClobber(k.path, pemBytes); err != nil {
		_ = st.close()
		_ = removeFile(spent)
		return nil, fmt.Errorf("privacypass: save key: %w", err)
	}
	k.store = st
	i.keys = append(i.keys, k)
	sortKeys(i.keys)
	i.cfg.Logger.Info("privacypass: made a key", "not_before", notBefore.Unix(),
		"key_id", base64.RawURLEncoding.EncodeToString(k.id[:]))
	return k, nil
}

func (i *Issuer) truncatedIDTaken(b byte) bool {
	for _, k := range i.keys {
		if k.truncatedID() == b {
			return true
		}
	}
	return false
}

// openStores opens the spent-nonce store of every live key that has none yet. A missing store is
// an error unless Config.AllowMissingSpentStore is set: a new empty store would accept every
// token already spent under the key.
func (i *Issuer) openStores(now time.Time) error {
	for _, k := range i.sched.live(i.keys, now) {
		if k.store != nil {
			continue
		}
		path := k.spentPath(i.cfg.KeyDir)
		s, err := openSpentStore(path, k.id, i.cfg.SpentCap, false)
		if errors.Is(err, errSpentStoreGone) && i.cfg.AllowMissingSpentStore {
			i.cfg.Logger.Warn("privacypass: a key's spent-nonce store is missing; starting it empty, so tokens "+
				"spent under this key before are accepted again", "not_before", k.notBefore.Unix())
			s, err = openSpentStore(path, k.id, i.cfg.SpentCap, true)
		}
		if errors.Is(err, errSpentStoreGone) {
			return fmt.Errorf("%w: key %s has no store %s", ErrSpentStoreMissing,
				filepath.Base(k.path), filepath.Base(path))
		}
		if err != nil {
			return fmt.Errorf("privacypass: %w", err)
		}
		k.store = s
	}
	return nil
}

// retire deletes a key, then closes and deletes its store. The key goes first so that a crash in
// between leaves an orphan store (removed at startup), never a key without its store.
func (i *Issuer) retire(k *key) error {
	if err := removeFile(k.path); err != nil {
		return err
	}
	// k.store stays set: a request holding an older snapshot may still use it, and gets an error
	// from the closed store.
	if k.store != nil {
		if err := k.store.close(); err != nil {
			return err
		}
	}
	if err := removeFile(k.spentPath(i.cfg.KeyDir)); err != nil {
		return err
	}
	i.cfg.Logger.Info("privacypass: retired a key", "not_before", k.notBefore.Unix())
	return nil
}

// publish builds and swaps in a new snapshot.
func (i *Issuer) publish(now time.Time) {
	live := i.sched.live(i.keys, now)
	pub := i.sched.published(i.sched.listed(live, now), now)
	st := &state{}
	for _, k := range live {
		if k.store != nil {
			st.live = append(st.live, k)
		}
	}
	for _, k := range pub {
		st.challenges = append(st.challenges, challengeValue(i.challenge, k.spki))
	}
	st.directory = i.directoryJSON(pub)
	i.st.Store(st)
}

// Directory is the issuer directory (RFC 9578 section 4) with the Otus batch fields.
type Directory struct {
	IssuerRequestURI string         `json:"issuer-request-uri"`
	TokenKeys        []DirectoryKey `json:"token-keys"`
	BatchRequestURI  string         `json:"otus-batch-request-uri"`
	BatchMax         int            `json:"otus-batch-max"`
}

// DirectoryKey is one entry of token-keys.
type DirectoryKey struct {
	TokenType int    `json:"token-type"`
	TokenKey  string `json:"token-key"`
	NotBefore int64  `json:"not-before"`
}

func (i *Issuer) directoryJSON(keys []*key) []byte {
	return directoryJSON(keys, i.cfg.BatchMax)
}

func directoryJSON(keys []*key, batchMax int) []byte {
	d := Directory{
		IssuerRequestURI: TokenRequestPath,
		TokenKeys:        []DirectoryKey{},
		BatchRequestURI:  BatchPath,
		BatchMax:         batchMax,
	}
	for _, k := range keys {
		d.TokenKeys = append(d.TokenKeys, DirectoryKey{
			TokenType: int(TokenType),
			TokenKey:  base64.URLEncoding.EncodeToString(k.spki),
			NotBefore: k.notBefore.Unix(),
		})
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		panic(err) // a fixed struct of strings and numbers
	}
	return append(b, '\n')
}

// DirectoryJSON returns the issuer directory as served now.
func (i *Issuer) DirectoryJSON() []byte { return i.st.Load().directory }

// MirrorDocument returns the key mirror document: the issuer directory format, listing the keys
// the directory names now and the next key before the directory publishes it, at most
// MaxPublished (see schedule.listed), so the directory never names a key the mirror lacks. The
// operator puts it at the mirror URL (RELAY_KEY_MIRROR) whenever it changes, which is once per
// rotation period, as soon as the next key exists. It returns nil after Close.
func (i *Issuer) MirrorDocument() []byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil
	}
	return mirrorJSON(i.sched, i.keys, i.now(), i.cfg.BatchMax)
}

// MirrorFileName is the file in the key dir where the Issuer keeps the current key mirror
// document (see MirrorDocument), computed with its own rotation and batch max. Maintain rewrites
// it, atomically, whenever the document changes.
const MirrorFileName = "mirror.json"

// mirrorFileMode is the mode of MirrorFileName. The document is public; the key dir around it
// stays closed.
const mirrorFileMode = 0o644

func mirrorJSON(s schedule, keys []*key, now time.Time, batchMax int) []byte {
	return directoryJSON(s.listed(s.live(keys, now), now), batchMax)
}

// ExportMirror reads the keys in cfg.KeyDir and returns the key mirror document (see
// MirrorDocument). It only reads: it takes no lock, makes, changes or removes no file, and skips a
// key file that disappears while it reads (a key the relay retires). It is safe to run while the
// relay runs. Only KeyDir, Rotation, BatchMax and Now of cfg are used; the zero values take the
// same defaults as in New. It does not make keys: start the relay once first.
func ExportMirror(cfg Config) ([]byte, error) {
	if cfg.KeyDir == "" {
		return nil, errors.New("privacypass: key dir is required")
	}
	if cfg.Rotation == 0 {
		cfg.Rotation = DefaultRotation
	}
	if cfg.BatchMax == 0 {
		cfg.BatchMax = DefaultBatchMax
	}
	if cfg.Rotation <= PublishAhead || cfg.Rotation%time.Second != 0 || cfg.BatchMax < 1 || cfg.BatchMax > MaxBatchLimit {
		return nil, errors.New("privacypass: bad rotation or batch max")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	keys, err := loadKeys(cfg.KeyDir, true)
	if err != nil {
		return nil, fmt.Errorf("privacypass: load keys: %w", err)
	}
	s := schedule{period: cfg.Rotation}
	now := cfg.Now().Truncate(time.Second)
	if len(s.live(keys, now)) == 0 {
		return nil, errors.New("privacypass: no live keys in the key dir; start the relay first")
	}
	return mirrorJSON(s, keys, now, cfg.BatchMax), nil
}

// Close closes the spent-nonce stores and releases the key dir. Calling it again does nothing.
// It may be called before or after Run returns and while requests are in flight: from then on
// Authenticate returns auth.ErrUnavailable, the handler answers 503, and Maintain and
// MirrorDocument do nothing, so no store is opened again.
func (i *Issuer) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil
	}
	i.closed = true
	// Requests that loaded the old snapshot may still reach a store; a closed store answers
	// with an error, which they turn into 503 or ErrUnavailable.
	i.st.Store(&state{closed: true, directory: directoryJSON(nil, i.cfg.BatchMax)})
	var errs []error
	for _, k := range i.keys {
		if k.store != nil {
			errs = append(errs, k.store.close())
		}
	}
	if i.lock != nil {
		errs = append(errs, i.lock.Close())
	}
	return errors.Join(errs...)
}

// removeOrphanStores deletes spent-nonce stores whose key is gone, left by a crash during
// retirement.
func removeOrphanStores(dir string, keys []*key) {
	want := map[string]bool{}
	for _, k := range keys {
		want[filepath.Base(k.spentPath(dir))] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, spentPrefix) && strings.HasSuffix(n, spentSuffix) && !want[n] {
			_ = removeFile(filepath.Join(dir, n))
		}
	}
}

// removeTempFiles deletes temporary files a crash left behind.
func removeTempFiles(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tmpPrefix) && e.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
