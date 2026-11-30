package clientkey

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestPrefix(t *testing.T) {
	cases := map[string]string{
		"192.0.2.7":                   "192.0.2.7/32",
		"::ffff:192.0.2.7":            "192.0.2.7/32",
		"2001:db8:aa:bbcc:1::1":       "2001:db8:aa:bb00::/56",
		"2001:db8:aa:bbff:ffff::ffff": "2001:db8:aa:bb00::/56",
		"fe80::1%eth0":                "fe80::/56",
	}
	for in, want := range cases {
		if got := prefix(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("prefix(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestKey(t *testing.T) {
	k := New()
	a := k.Key(netip.MustParseAddr("2001:db8:aa:bb01::1"))
	b := k.Key(netip.MustParseAddr("2001:db8:aa:bbfe::9"))
	c := k.Key(netip.MustParseAddr("2001:db8:aa:bc00::1"))
	if a != b {
		t.Error("same /56 gave different keys")
	}
	if a == c {
		t.Error("different /56 gave the same key")
	}
	if k.Key(netip.MustParseAddr("192.0.2.1")) == k.Key(netip.MustParseAddr("192.0.2.2")) {
		t.Error("different IPv4 addresses gave the same key")
	}
	if k.Key(netip.MustParseAddr("192.0.2.1")) != k.Key(netip.MustParseAddr("::ffff:192.0.2.1")) {
		t.Error("mapped IPv4 gave a different key")
	}
	if New().Key(netip.MustParseAddr("192.0.2.1")) == k.Key(netip.MustParseAddr("192.0.2.1")) {
		t.Error("two keyers agree")
	}
}

func TestAddrOf(t *testing.T) {
	if a, ok := AddrOf("[2001:db8::1]:443"); !ok || a.String() != "2001:db8::1" {
		t.Errorf("string: %v %v", a, ok)
	}
	if a, ok := AddrOf(&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}); !ok || a.String() != "192.0.2.1" {
		t.Errorf("tcp: %v %v", a, ok)
	}
	if _, ok := AddrOf("nonsense"); ok {
		t.Error("parsed nonsense")
	}
	if _, ok := AddrOf((*net.TCPAddr)(nil)); ok {
		t.Error("parsed a nil TCPAddr")
	}
	if a, ok := AddrOf(&net.UDPAddr{IP: net.ParseIP("2001:db8::2"), Port: 1}); !ok || a.String() != "2001:db8::2" {
		t.Errorf("udp: %v %v", a, ok)
	}
	if _, ok := AddrOf(nil); ok {
		t.Error("parsed nil")
	}
	if _, ok := AddrOf(42); ok {
		t.Error("parsed an int")
	}
}

func TestKeyerHidesSecret(t *testing.T) {
	k := New()
	if got := fmt.Sprintf("%v %+v %s %#v %v %#v", k, k, k, k, *k, *k); strings.Contains(got, "secret") || strings.Contains(got, "[") {
		t.Errorf("formatted keyer shows internals: %s", got)
	}
	defer func() {
		if recover() == nil {
			t.Error("invalid address did not panic")
		}
	}()
	k.Key(netip.Addr{})
}

func TestZeroKeyerPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("zero Keyer did not panic")
		}
	}()
	var k Keyer
	k.Key(netip.MustParseAddr("192.0.2.1"))
}
