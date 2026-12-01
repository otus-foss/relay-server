package privacypass

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// Key directory layout (RELAY_KEY_DIR), one relay per directory:
//
//	key-<not-before unix seconds>.pem   PKCS#8 RSA-2048 private key, mode 0600
//	spent-<token_key_id hex>.db        spent-nonce store of that key (bbolt), mode 0600
//	mirror.json                        the current key mirror document, mode 0644 (MirrorFileName)
//
// A key's not-before is when it starts issuing. A key's store is created before its key file, and
// deleted after it, so a key file never lacks its store; a key whose store is missing is a startup
// error (see Config.AllowMissingSpentStore). Key files are written to a temporary file, synced,
// hard-linked into place (never replacing a file) and the directory synced, so a crash never
// leaves a partial key.

const (
	// DefaultRotation is the default rotation period P.
	DefaultRotation = 30 * 24 * time.Hour
	// PublishAhead is how long before it starts issuing a key appears in the directory.
	PublishAhead = 48 * time.Hour
	// MaxPublished is the most keys the directory lists at once.
	MaxPublished = 3

	keyPrefix   = "key-"
	keySuffix   = ".pem"
	spentPrefix = "spent-"
	spentSuffix = ".db"
	tmpPrefix   = ".tmp-"
)

type key struct {
	notBefore time.Time
	priv      *rsa.PrivateKey
	spki      []byte
	id        [32]byte
	signer    blindrsa.Signer
	path      string
	store     *spentStore // nil when loaded read-only
	// warnedAhead is set once Maintain logged that the key starts too far ahead. Guarded by
	// Issuer.mu.
	warnedAhead bool
}

func (k *key) truncatedID() byte { return k.id[31] }

func (k *key) spentPath(dir string) string {
	return filepath.Join(dir, spentPrefix+hex.EncodeToString(k.id[:])+spentSuffix)
}

func newKey(priv *rsa.PrivateKey, notBefore time.Time, path string) (*key, error) {
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("invalid key: %w", err)
	}
	der, err := MarshalSPKI(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &key{
		notBefore: notBefore,
		priv:      priv,
		spki:      der,
		id:        KeyID(der),
		signer:    blindrsa.NewSigner(priv),
		path:      path,
	}, nil
}

// keyFileName returns the file name of a key that starts issuing at notBefore.
func keyFileName(notBefore time.Time) string {
	return keyPrefix + strconv.FormatInt(notBefore.Unix(), 10) + keySuffix
}

// parseKeyFileName returns the not-before of a key file name.
func parseKeyFileName(name string) (time.Time, bool) {
	s, ok := strings.CutPrefix(name, keyPrefix)
	if !ok {
		return time.Time{}, false
	}
	s, ok = strings.CutSuffix(s, keySuffix)
	if !ok || s == "" || strings.TrimLeft(s, "0123456789") != "" {
		return time.Time{}, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(v, 0), true
}

// loadKeys reads every key file in dir, sorted by not-before, oldest first. With skipGone, a key
// file that disappears between listing and reading (retired by a running relay) is skipped.
func loadKeys(dir string, skipGone bool) ([]*key, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var keys []*key
	for _, e := range entries {
		nb, ok := parseKeyFileName(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		k, err := readKeyFile(path, nb)
		if skipGone && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		keys = append(keys, k)
	}
	sortKeys(keys)
	return keys, nil
}

// sortKeys sorts keys by not-before, oldest first.
func sortKeys(keys []*key) {
	sort.Slice(keys, func(i, j int) bool { return keys[i].notBefore.Before(keys[j].notBefore) })
}

func readKeyFile(path string, notBefore time.Time) (*key, error) {
	b, err := os.ReadFile(path) //nolint:gosec // path is a key file name inside the configured key dir
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("not a PKCS#8 PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errKeyType
	}
	return newKey(priv, notBefore, path)
}

// encodeKeyPEM returns the PKCS#8 PEM encoding of priv.
func encodeKeyPEM(priv *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// writeFileNoClobber writes data to path with mode 0600 without ever replacing an existing file:
// temporary file, fsync, hard link to path (which fails if path exists), removal of the temporary
// file, fsync of the directory. A crash never leaves a partial file at path.
func writeFileNoClobber(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, tmpPrefix+"*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err = f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Link(tmp, path); err != nil {
		return err
	}
	if err = os.Remove(tmp); err != nil {
		return err
	}
	return syncDir(dir)
}

// writeFileReplace writes data to path with the given mode, replacing the file there in one step:
// temporary file, fsync, rename over path, fsync of the directory. Readers see the old file or
// the new one, never a partial one.
func writeFileReplace(path string, data []byte, mode os.FileMode) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, tmpPrefix+"*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the configured key dir
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// removeFile deletes path and syncs its directory. A missing file is not an error.
func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// generateRSAKey makes a new issuer key.
func generateRSAKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 8*Nk)
}

// schedule holds the rotation rules. All times are truncated to seconds.
type schedule struct {
	period time.Duration
}

// retiresAt is when a key stops verifying and is deleted: two periods after it starts issuing.
func (s schedule) retiresAt(k *key) time.Time { return k.notBefore.Add(2 * s.period) }

// publishedAt is when a key appears in the directory.
func (s schedule) publishedAt(k *key) time.Time { return k.notBefore.Add(-PublishAhead) }

// live returns the keys that have not retired at now and fit the schedule at now: a key whose
// not-before is more than one period ahead was made under a wrong clock and is ignored (see
// tooFarAhead).
func (s schedule) live(keys []*key, now time.Time) []*key {
	var out []*key
	for _, k := range keys {
		if now.Before(s.retiresAt(k)) && !s.tooFarAhead(k, now) {
			out = append(out, k)
		}
	}
	return out
}

// tooFarAhead reports whether k starts issuing more than one period after now. The schedule never
// makes such a key: the next key starts one period after the current one, which has started.
func (s schedule) tooFarAhead(k *key, now time.Time) bool {
	return k.notBefore.After(now.Add(s.period))
}

// issuing returns the key that issues at now: the newest key whose not-before has passed, if its
// issuing period has not ended. keys are sorted oldest first.
func (s schedule) issuing(keys []*key, now time.Time) *key {
	for i := len(keys) - 1; i >= 0; i-- {
		k := keys[i]
		if !k.notBefore.After(now) {
			if now.Before(k.notBefore.Add(s.period)) {
				return k
			}
			return nil
		}
	}
	return nil
}

// listed returns the keys the mirror lists at now, newest first, at most MaxPublished; the
// directory lists those of them that are published (see published), so it never names a key the
// mirror lacks. live are the live keys at now, oldest first.
//
// Normally these are the next key, the issuing key and the previous key, which is all of live.
// When more keys are live (after a clock step back made an extra key), they are picked in this
// order: the newest key that has started (the issuing key), the nearest key that has not started
// (the next key), the older started keys newest first (they still verify tokens clients hold),
// then the later keys that have not started.
func (s schedule) listed(live []*key, now time.Time) []*key {
	var started, ahead []*key // newest first, nearest first
	for i := len(live) - 1; i >= 0; i-- {
		if k := live[i]; !k.notBefore.After(now) {
			started = append(started, k)
		}
	}
	for _, k := range live {
		if k.notBefore.After(now) {
			ahead = append(ahead, k)
		}
	}
	var pick []*key
	if len(started) > 0 {
		pick = append(pick, started[0])
		started = started[1:]
	}
	if len(ahead) > 0 {
		pick = append(pick, ahead[0])
		ahead = ahead[1:]
	}
	pick = append(pick, started...)
	pick = append(pick, ahead...)
	pick = pick[:min(len(pick), MaxPublished)]
	sort.Slice(pick, func(i, j int) bool { return pick[i].notBefore.After(pick[j].notBefore) })
	return pick
}

// published returns the keys of listed (newest first) that the directory names at now. A client
// uses the first one whose not-before has passed (RFC 9578 section 4), which is the issuing key.
func (s schedule) published(listed []*key, now time.Time) []*key {
	var out []*key
	for _, k := range listed {
		if !now.Before(s.publishedAt(k)) && now.Before(s.retiresAt(k)) {
			out = append(out, k)
		}
	}
	return out
}
