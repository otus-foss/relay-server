// Package pptest provides fixed RSA-2048 issuer keys for tests, so tests never generate keys
// (slow, especially under -race). The keys are public: never use them outside tests.
package pptest

import (
	"crypto/rsa"
	"crypto/x509"
	"embed"
	"encoding/pem"
	"path"
	"sort"
	"sync"
)

//go:embed testdata/keys/*.pem
var keyFiles embed.FS

// Keys returns the fixed test keys, always in the same order.
var Keys = sync.OnceValue(func() []*rsa.PrivateKey {
	entries, err := keyFiles.ReadDir("testdata/keys")
	if err != nil {
		panic(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	keys := make([]*rsa.PrivateKey, 0, len(names))
	for _, n := range names {
		b, err := keyFiles.ReadFile(path.Join("testdata/keys", n))
		if err != nil {
			panic(err)
		}
		block, _ := pem.Decode(b)
		if block == nil {
			panic("pptest: bad key file " + n)
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			panic(err)
		}
		keys = append(keys, k.(*rsa.PrivateKey))
	}
	return keys
})

// Generator hands out the test keys in turn, starting with the first. Its Generate method fits
// privacypass.Config.GenerateKey. The zero value is ready to use.
type Generator struct {
	mu   sync.Mutex
	next int
}

// Generate returns the next test key, wrapping around after the last.
func (g *Generator) Generate() (*rsa.PrivateKey, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	keys := Keys()
	k := keys[g.next%len(keys)]
	g.next++
	return k, nil
}
