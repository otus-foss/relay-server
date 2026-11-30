package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestNewStatic(t *testing.T) {
	if _, err := NewStatic(nil); err == nil {
		t.Error("no secrets accepted")
	}
	if _, err := NewStatic([]string{"a", ""}); err == nil {
		t.Error("empty secret accepted")
	}
	for _, bad := range []string{"a b", "a\tb", " ab", "ab\n", "a\x00b", "a\x7fb", "a\u00a0b", "a\u2028b"} {
		_, err := NewStatic([]string{"ok", bad})
		if err == nil {
			t.Errorf("%q accepted", bad)
			continue
		}
		if strings.Contains(err.Error(), bad) {
			t.Errorf("error quotes the secret: %v", err)
		}
	}
	if _, err := NewStatic([]string{"tok-\u00e9_~+/="}); err != nil {
		t.Errorf("printable secret refused: %v", err)
	}
}

func TestStatic(t *testing.T) {
	s, err := NewStatic([]string{"first-secret", "second-secret"})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"Bearer first-secret":   true,
		"Bearer second-secret":  true,
		"bearer second-secret":  true,
		"BEARER first-secret":   true,
		"Bearer   first-secret": true,
		"Bearer first-secre":    false,
		"Bearer first-secretx":  false,
		"Bearer ":               false,
		"Bearer":                false,
		"":                      false,
		"Basic first-secret":    false,
		"first-secret":          false,
		"Bearer first secret":   false,
		"Bearer first-secret\t": false,
		"Bearerfirst-secret":    false,
		"PrivateToken token=x":  false,
	}
	for v, want := range cases {
		err := s.Authenticate(context.Background(), v)
		if (err == nil) != want {
			t.Errorf("%q: %v", v, err)
		}
		if err != nil && !errors.Is(err, ErrUnauthorized) {
			t.Errorf("%q: unexpected error %v", v, err)
		}
	}
	if got := s.Challenges(); !slices.Equal(got, []string{"Bearer"}) {
		t.Errorf("challenges %v", got)
	}
}

func TestNone(t *testing.T) {
	var n None
	if n.Authenticate(context.Background(), "") != nil || n.Challenges() != nil {
		t.Error("none")
	}
}

type fixed struct {
	err   error
	ch    []string
	calls int
}

func (f *fixed) Authenticate(context.Context, string) error { f.calls++; return f.err }
func (f *fixed) Challenges() []string                       { return f.ch }

func TestChain(t *testing.T) {
	deny := &fixed{err: ErrUnauthorized, ch: []string{"A x=1", "A x=2"}}
	down := &fixed{err: ErrUnavailable}
	odd := &fixed{err: errors.New("disk on fire")}
	ok := &fixed{ch: []string{"Bearer"}}

	cases := []struct {
		chain Chain
		want  error
	}{
		{Chain{}, ErrUnauthorized},
		{Chain{deny}, ErrUnauthorized},
		{Chain{deny, ok}, nil},
		{Chain{down, ok}, nil},
		{Chain{down, deny}, ErrUnavailable},
		{Chain{deny, odd}, ErrUnavailable},
	}
	for i, c := range cases {
		err := c.chain.Authenticate(context.Background(), "v")
		if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%d: got %v want %v", i, err, c.want)
		}
	}

	// The first success stops the chain.
	first, second := &fixed{}, &fixed{}
	if err := (Chain{first, second}).Authenticate(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if first.calls != 1 || second.calls != 0 {
		t.Errorf("calls %d %d", first.calls, second.calls)
	}

	got := Chain{deny, down, ok}.Challenges()
	if !slices.Equal(got, []string{"A x=1", "A x=2", "Bearer"}) {
		t.Errorf("challenges %v", got)
	}
}

var (
	_ Authenticator = (*Static)(nil)
	_ Authenticator = None{}
	_ Authenticator = Chain{}
)
