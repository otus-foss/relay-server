package privacypass

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The spent-nonce store of one key: a bbolt file next to the key. Every check-and-set is one
// read-write transaction, committed and synced before Spend returns, so a token is durably spent
// before the relay answers 200. bbolt allows one writer at a time, which makes the check and the
// write atomic with respect to every other Spend.

// DefaultSpentCap is the default number of spent nonces one key may record. Each entry costs
// roughly 100 bytes on disk.
const DefaultSpentCap = 16_000_000

var (
	errStoreFull = errors.New("privacypass: spent-nonce store full")
	bucketSpent  = []byte("spent")
	bucketMeta   = []byte("meta")
	metaKeyID    = []byte("key_id")
	metaCount    = []byte("count")
	spentValue   = []byte{1}
)

type spentStore struct {
	once   sync.Once
	cerr   error
	db     *bolt.DB
	limit  int64
	n      atomic.Int64 // committed entries
	logged atomic.Bool  // "full" was logged
}

// openSpentStore opens or creates the store at path for the key keyID. It refuses a store made
// for another key.
func openSpentStore(path string, keyID [32]byte, limit int64) (*spentStore, error) {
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
			return errors.New("spent-nonce store belongs to another key")
		}
		s.n.Store(readCount(meta))
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init spent-nonce store: %w", err)
	}
	return s, nil
}

func readCount(meta *bolt.Bucket) int64 {
	v := meta.Get(metaCount)
	if len(v) != 8 {
		return 0
	}
	return int64(binary.BigEndian.Uint64(v)) //nolint:gosec // a count we wrote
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
			return errors.New("spent-nonce store damaged")
		}
		if b.Get(nonce) != nil {
			return nil
		}
		n := readCount(meta)
		if n >= s.limit {
			full = true
			return nil
		}
		if err := b.Put(nonce, spentValue); err != nil {
			return err
		}
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], uint64(n+1)) //nolint:gosec // n >= 0
		if err := meta.Put(metaCount, c[:]); err != nil {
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

// full reports whether the store reached its cap.
func (s *spentStore) full() bool { return s.n.Load() >= s.limit }

// close closes the store once; later calls return the first result.
func (s *spentStore) close() error {
	s.once.Do(func() { s.cerr = s.db.Close() })
	return s.cerr
}
