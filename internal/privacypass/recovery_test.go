package privacypass

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The recovery settings apply to the start they are given for, never to a later Maintain.
func TestRecoveryOnlyAtStart(t *testing.T) {
	e := newTestEnv(t, nil)
	if err := e.iss.Close(); err != nil {
		t.Fatal(err)
	}
	// Every key has retired: the start needs a key reset.
	later := testEpoch.Add(10 * DefaultRotation)
	e.clock.Set(later)
	e.cfg.AllowKeyReset = true
	e.cfg.AllowMissingSpentStore = true
	e.iss = e.open()
	if e.iss.cfg.AllowKeyReset || e.iss.cfg.AllowMissingSpentStore {
		t.Fatal("recovery settings still on after New")
	}

	// A clock jump while running must not reset the keys again.
	before := dirSnapshot(t, e.cfg.KeyDir)
	e.clock.Set(later.Add(10 * DefaultRotation))
	if err := e.iss.Maintain(); !errors.Is(err, ErrNoKeyFits) {
		t.Fatalf("clock jump after a reset start: %v, want ErrNoKeyFits", err)
	}
	if !sameSnapshot(before, dirSnapshot(t, e.cfg.KeyDir)) {
		t.Fatal("a Maintain after the start reset the keys")
	}
}

// The recovery errors match their sentinels and name no Go field, so the relay can name its own
// settings.
func TestRecoveryErrors(t *testing.T) {
	e := newTestEnv(t, nil)
	if err := e.iss.Close(); err != nil {
		t.Fatal(err)
	}
	k := e.iss.keys[0]
	if err := os.Remove(k.spentPath(e.cfg.KeyDir)); err != nil {
		t.Fatal(err)
	}
	_, err := New(e.cfg)
	if !errors.Is(err, ErrSpentStoreMissing) || !strings.Contains(err.Error(), filepath.Base(k.path)) {
		t.Fatalf("missing store: %v", err)
	}
	e.clock.Set(testEpoch.Add(10 * DefaultRotation))
	_, err2 := New(e.cfg)
	for _, err := range []error{err, err2} {
		if strings.Contains(err.Error(), "Config.") || strings.Contains(err.Error(), "Allow") {
			t.Errorf("error names a Go field: %v", err)
		}
	}
}

// The Issuer keeps the current mirror document in the key dir and rewrites it only when it
// changes.
func TestMirrorFile(t *testing.T) {
	var logs logBuffer
	e := newTestEnv(t, func(c *Config) { c.Logger = logs.logger() })
	path := filepath.Join(e.cfg.KeyDir, MirrorFileName)
	read := func() ([]byte, os.FileInfo) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return b, fi
	}
	b, fi := read()
	if !bytes.Equal(b, e.iss.MirrorDocument()) {
		t.Fatalf("mirror file differs from MirrorDocument:\n%s", b)
	}
	if fi.Mode().Perm() != mirrorFileMode {
		t.Errorf("mode %#o, want %#o", fi.Mode().Perm(), mirrorFileMode)
	}
	if m := directoryOf(t, b); len(m.TokenKeys) != 2 || m.BatchMax != DefaultBatchMax {
		t.Errorf("mirror file: %+v", m)
	}

	// Unchanged content: the file stays, also across a restart.
	e.clock.Add(time.Hour)
	if err := e.iss.Maintain(); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	if _, fi2 := read(); !os.SameFile(fi, fi2) {
		t.Error("mirror file rewritten without a change")
	}

	// A new key changes it.
	e.clock.Set(testEpoch.Add(DefaultRotation))
	if err := e.iss.Maintain(); err != nil {
		t.Fatal(err)
	}
	b, fi2 := read()
	if os.SameFile(fi, fi2) || !bytes.Equal(b, e.iss.MirrorDocument()) || len(directoryOf(t, b).TokenKeys) != 3 {
		t.Fatalf("mirror file after the next key:\n%s", b)
	}

	// A failed write is logged, leaves no temporary file and is retried.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.clock.Set(testEpoch.Add(2 * DefaultRotation))
	if err := e.iss.Maintain(); err != nil {
		t.Fatalf("a failed mirror write failed Maintain: %v", err)
	}
	if !strings.Contains(logs.String(), "writing the key mirror file failed") {
		t.Errorf("no log of the failed write: %s", logs.String())
	}
	if tmps, _ := filepath.Glob(filepath.Join(e.cfg.KeyDir, tmpPrefix+"*")); len(tmps) != 0 {
		t.Errorf("temporary files left: %v", tmps)
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := e.iss.Maintain(); err != nil {
		t.Fatal(err)
	}
	if b, _ := read(); !bytes.Equal(b, e.iss.MirrorDocument()) {
		t.Fatal("mirror file not written again")
	}
}
