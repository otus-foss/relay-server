package privacypass

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The spent-nonce store of one key: a bbolt file next to the key. Every check-and-set is one
// read-write transaction, committed and synced before Spend returns, so a token is durably spent
// before the relay answers 200. bbolt allows one writer at a time, which makes the check and the
// write atomic with respect to every other Spend.
//
// The store also counts the tokens issued under its key, durably and before they are signed. The
// relay issues at most limit tokens per key, so the spent nonces of its own tokens can never fill
// the store: an honest token is never refused because the store is full.

// DefaultSpentCap is the default number of spent nonces one key may record. Each entry costs
// roughly 100 bytes on disk.
const DefaultSpentCap = 16_000_000

var (
	errStoreFull       = errors.New("privacypass: spent-nonce store full")
	errKeyExhausted    = errors.New("privacypass: key issued its cap of tokens")
	errSpentStoreGone  = errors.New("spent-nonce store missing")
	bucketSpent        = []byte("spent")
	bucketMeta         = []byte("meta")
	metaKeyID          = []byte("key_id")
	metaCount          = []byte("count")
	metaIssued         = []byte("issued")
	spentValue         = []byte{1}
	errStoreDamaged    = errors.New("spent-nonce store damaged")
	errStoreOtherKeyID = errors.New("spent-nonce store belongs to another key")
)

type spentStore struct {
	once      sync.Once
	cerr      error
	db        *bolt.DB
	limit     int64
	n         atomic.Int64 // committed entries
	issued    atomic.Int64 // committed issued-token count
	logged    atomic.Bool  // "full" was logged
	exhausted atomic.Bool  // "key exhausted" was logged
}

// openSpentStore opens the store at path for the key keyID. With create false a missing file is
// errSpentStoreGone, never a new empty store: an empty store would accept every token spent
// before. It refuses a store made for another key.
func openSpentStore(path string, keyID [32]byte, limit int64, create bool) (*spentStore, error) {
	if !create {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return nil, errSpentStoreGone
		}
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open spent-nonce store: %w", err)
	}
	s := &spentStore{db: db, limit: limit}
	err = db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bucketSpent); err != nil {
			return err
		}
		meta, err := tx.CreateBucketIfNotExists(bucketMeta)
		if err != nil {
			return err
		}
		switch id := meta.Get(metaKeyID); {
		case id == nil:
			if err := meta.Put(metaKeyID, keyID[:]); err != nil {
				return err
			}
		case !bytes.Equal(id, keyID[:]):
			return errStoreOtherKeyID
		}
		n, issued := readCounter(meta, metaCount), readCounter(meta, metaIssued)
		if issued < n {
			// A store from before the issued counter: every spent token was issued.
			issued = n
			if err := putCounter(meta, metaIssued, issued); err != nil {
				return err
			}
		}
		s.n.Store(n)
		s.issued.Store(issued)
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init spent-nonce store: %w", err)
	}
	return s, nil
}

func readCounter(meta *bolt.Bucket, name []byte) int64 {
	v := meta.Get(name)
	if len(v) != 8 {
		return 0
	}
	return int64(binary.BigEndian.Uint64(v)) //nolint:gosec // a count we wrote
}

func putCounter(meta *bolt.Bucket, name []byte, n int64) error {
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(n)) //nolint:gosec // n >= 0
	return meta.Put(name, c[:])
}

// spend records nonce. It returns true when the nonce was new, false when it was spent before,
// and errStoreFull when the store reached its cap.
//
// It uses Batch, which groups concurrent spends into one transaction and one fsync. Batch may run
// the function more than once when a transaction is retried; the function returns no error of its
// own and sets its result from scratch on every run, so only the run that commits counts.
func (s *spentStore) spend(nonce []byte) (bool, error) {
	var fresh, full bool
	err := s.db.Batch(func(tx *bolt.Tx) error {
		fresh, full = false, false
		b := tx.Bucket(bucketSpent)
		meta := tx.Bucket(bucketMeta)
		if b == nil || meta == nil {
			return errStoreDamaged
		}
		if b.Get(nonce) != nil {
			return nil
		}
		n := readCounter(meta, metaCount)
		if n >= s.limit {
			full = true
			return nil
		}
		if err := b.Put(nonce, spentValue); err != nil {
			return err
		}
		if err := putCounter(meta, metaCount, n+1); err != nil {
			return err
		}
		fresh = true
		return nil
	})
	if err != nil {
		return false, err
	}
	if full {
		return false, errStoreFull
	}
	if fresh {
		s.n.Add(1)
	}
	return fresh, nil
}

// reserveIssue durably counts n tokens as issued under the store's key before they are signed. It
// returns errKeyExhausted, counting nothing, when that would pass the cap. Like spend it uses
// Batch, so concurrent issuance shares one fsync.
func (s *spentStore) reserveIssue(n int) error {
	var exhausted bool
	var issued int64
	err := s.db.Batch(func(tx *bolt.Tx) error {
		exhausted = false
		meta := tx.Bucket(bucketMeta)
		if meta == nil {
			return errStoreDamaged
		}
		issued = readCounter(meta, metaIssued)
		if issued+int64(n) > s.limit {
			exhausted = true
			return nil
		}
		issued += int64(n)
		return putCounter(meta, metaIssued, issued)
	})
	if err != nil {
		return err
	}
	if exhausted {
		return errKeyExhausted
	}
	// Batch runs commit in order, but goroutines may store out of order: keep the largest.
	for {
		old := s.issued.Load()
		if old >= issued || s.issued.CompareAndSwap(old, issued) {
			break
		}
	}
	return nil
}

// exhaustedFor reports whether the key cannot issue n more tokens. reserveIssue decides; this is
// the cheap check before the work.
func (s *spentStore) exhaustedFor(n int) bool { return s.issued.Load()+int64(n) > s.limit }

// close closes the store once; later calls return the first result.
func (s *spentStore) close() error {
	s.once.Do(func() { s.cerr = s.db.Close() })
	return s.cerr
}
