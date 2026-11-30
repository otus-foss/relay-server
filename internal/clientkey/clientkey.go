// Package clientkey turns a client address into the key the relay counts limits by: the IPv4
// address, or the IPv6 /56. Keys are a keyed hash with a secret made at startup, so the limit
// tables never hold client addresses and keys from different runs cannot be linked.
package clientkey

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"net/netip"
)

// Key identifies one client for limits. It is not an address and cannot be turned back into one
// without the process secret.
type Key [16]byte

// Keyer makes Keys with one secret.
type Keyer struct {
	secret [32]byte
}

// New returns a Keyer with a fresh random secret.
func New() *Keyer {
	k := &Keyer{}
	if _, err := rand.Read(k.secret[:]); err != nil {
		panic("clientkey: no randomness")
	}
	return k
}

// prefix returns the network a client is counted as: the IPv4 address (after unmapping
// IPv4-mapped IPv6) or the IPv6 /56. Clients reaching the relay through NAT64 share one /56;
// running the relay behind NAT64 is not supported.
func prefix(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32)
	}
	p, _ := addr.Prefix(56)
	return p
}

// String hides the secret from fmt.
func (Keyer) String() string { return "clientkey.Keyer" }

// GoString hides the secret from fmt's %#v.
func (Keyer) GoString() string { return "clientkey.Keyer{}" }

// Key returns the key for addr. addr must be valid: callers get it from AddrOf and refuse the
// connection when AddrOf reports none, so unidentified clients never share one bucket.
func (k *Keyer) Key(addr netip.Addr) Key {
	if !addr.IsValid() {
		panic("clientkey: invalid address")
	}
	if k.secret == [32]byte{} {
		panic("clientkey: Keyer not made with New")
	}
	p := prefix(addr)
	b := p.Addr().As16()
	mac := hmac.New(sha256.New, k.secret[:])
	mac.Write(b[:])
	if addr.Unmap().Is4() {
		mac.Write([]byte{4})
	} else {
		mac.Write([]byte{6})
	}
	var out Key
	copy(out[:], mac.Sum(nil))
	return out
}

// AddrOf returns the IP address of a net.Addr or of an "ip:port" string such as
// http.Request.RemoteAddr. It returns false when there is none.
func AddrOf(a any) (netip.Addr, bool) {
	switch v := a.(type) {
	case *net.TCPAddr:
		if v == nil {
			return netip.Addr{}, false
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		return ip.Unmap(), ok
	case net.Addr:
		return AddrOf(v.String())
	case string:
		ap, err := netip.ParseAddrPort(v)
		if err != nil {
			return netip.Addr{}, false
		}
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}
