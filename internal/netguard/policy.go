// Package netguard decides which addresses a tunnel may reach and dials them so that the check
// runs on the exact address handed to connect(2). See "Destination rules" in docs/protocol.md.
package netguard

import (
	"errors"
	"net/netip"
	"syscall"
)

// ErrForbidden means the destination address is not public or the operator refused it. The relay
// answers 403.
var ErrForbidden = errors.New("netguard: destination not allowed")

// Policy is the set of destination rules. The zero value (and a nil *Policy) applies only the
// built-in rules. A Policy must not be changed while it is in use.
//
// Precedence, from strongest:
//
//  1. Always refused: cloud metadata addresses, all of link-local (169.254.0.0/16, fe80::/10),
//     SelfAddrs, Deny and the host's own interface addresses (Host).
//  2. Allow (for tests only): lets through addresses the built-in rules would refuse.
//  3. Built-in rules: the address must be public (see Check).
//
// For an IPv6 address with an IPv4 address embedded (NAT64 64:ff9b::/96, 6to4, Teredo) the
// embedded address must pass Check on its own as well, before Allow is looked at.
type Policy struct {
	// SelfAddrs are the relay's own public addresses (RELAY_SELF_ADDRS).
	SelfAddrs []netip.Prefix
	// Deny are extra networks the operator refuses (RELAY_DENY_CIDRS).
	Deny []netip.Prefix
	// Allow widens the built-in rules, for tests only (for example 127.0.0.0/8 to reach a local
	// fake upstream). It never lets through anything in the always-refused group above.
	Allow []netip.Prefix
	// Host holds the addresses of the machine's own network interfaces. Nil means none.
	Host *HostAddrs
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// alwaysRefused cannot be widened by Allow.
var alwaysRefused = mustPrefixes(
	// Link-local holds most metadata services (169.254.169.254 AWS, GCP, Azure, DigitalOcean,
	// Hetzner, OpenStack; 169.254.170.2 ECS task metadata; 169.254.169.253 AWS DNS;
	// 169.254.169.123 AWS NTP; fe80::a9fe:a9fe OpenStack).
	"169.254.0.0/16",
	"fe80::/10",
	"100.100.100.200/32", // Alibaba Cloud metadata
	"168.63.129.16/32",   // Azure WireServer (a public address)
	"192.0.0.192/32",     // Oracle Cloud metadata
	"fd00:ec2::/32",      // AWS IMDS, DNS and NTP over IPv6
	"fd20:ce::254/128",   // Google Cloud metadata over IPv6
)

// refusedV4 are IPv4 special-purpose ranges that are not public. Loopback, multicast, link-local,
// unspecified and broadcast are also refused by IsGlobalUnicast; they are listed for clarity.
var refusedV4 = mustPrefixes(
	"0.0.0.0/8",       // "this network"
	"10.0.0.0/8",      // RFC 1918
	"100.64.0.0/10",   // CGNAT
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local
	"172.16.0.0/12",   // RFC 1918
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation (TEST-NET-1)
	"192.88.99.0/24",  // deprecated 6to4 relay anycast
	"192.168.0.0/16",  // RFC 1918
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation (TEST-NET-2)
	"203.0.113.0/24",  // documentation (TEST-NET-3)
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, includes 255.255.255.255
)

var (
	// globalV6 is the IPv6 global unicast space. Every other IPv6 address is refused: loopback,
	// unspecified, IPv4-compatible ::/96, discard 100::/64, NAT64 local-use 64:ff9b:1::/48, SRv6
	// 5f00::/16, ULA fc00::/7, site-local fec0::/10, link-local and multicast. NAT64 64:ff9b::/96
	// is the one exception, handled by its embedded IPv4 address.
	globalV6  = netip.MustParsePrefix("2000::/3")
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	teredo    = netip.MustParsePrefix("2001::/32")
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// refusedV6 are ranges inside 2000::/3 that are not public.
var refusedV6 = mustPrefixes(
	// IETF protocol assignments: benchmarking 2001:2::/48, ORCHID 2001:10::/28, ORCHIDv2
	// 2001:20::/28, and the rest. Teredo 2001::/32 is decided by its embedded addresses first.
	"2001::/23",
	"2001:db8::/32", // documentation
	"3fff::/20",     // documentation
)

// Check returns nil if a tunnel may connect to addr, and ErrForbidden otherwise. Zoned addresses
// are always refused. IPv4-mapped IPv6 addresses are checked as IPv4.
func (p *Policy) Check(addr netip.Addr) error {
	if !addr.IsValid() || addr.Zone() != "" {
		return ErrForbidden
	}
	addr = addr.Unmap()
	if p.refusedAlways(addr) {
		return ErrForbidden
	}
	for _, e := range embeddedV4(addr) {
		if err := p.Check(e); err != nil {
			return ErrForbidden
		}
	}
	if p != nil && containsAny(p.Allow, addr) {
		return nil
	}
	if !public(addr) {
		return ErrForbidden
	}
	return nil
}

func (p *Policy) refusedAlways(a netip.Addr) bool {
	if containsAny(alwaysRefused, a) {
		return true
	}
	if p == nil {
		return false
	}
	return containsAny(p.SelfAddrs, a) || containsAny(p.Deny, a) || p.Host.Contains(a)
}

// public applies the built-in rules. Embedded IPv4 addresses are checked by the caller.
func public(a netip.Addr) bool {
	if a.Is4() {
		return a.IsGlobalUnicast() && !containsAny(refusedV4, a)
	}
	switch {
	case nat64.Contains(a), teredo.Contains(a), sixToFour.Contains(a):
		return true
	case !globalV6.Contains(a):
		return false
	}
	return !containsAny(refusedV6, a)
}

// embeddedV4 returns the IPv4 addresses an IPv6 address delivers to: the NAT64 destination, the
// 6to4 gateway, or the Teredo server and client.
func embeddedV4(a netip.Addr) []netip.Addr {
	if !a.Is6() {
		return nil
	}
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[12:16]))}
	case sixToFour.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[2:6]))}
	case teredo.Contains(a):
		server := netip.AddrFrom4([4]byte(b[4:8]))
		client := netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
		return []netip.Addr{server, client}
	}
	return nil
}

func containsAny(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if prefixContains(p, a) {
			return true
		}
	}
	return false
}

// prefixContains also matches an IPv4 address against an IPv4-mapped IPv6 prefix, so a list
// entry like ::ffff:10.0.0.0/104 works the way an operator expects.
func prefixContains(p netip.Prefix, a netip.Addr) bool {
	if !p.IsValid() {
		return false
	}
	if pa := p.Addr(); pa.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(pa.Unmap(), p.Bits()-96)
	}
	return p.Masked().Contains(a)
}

// Control is a net.Dialer Control hook. It parses the address the kernel is about to connect to
// and refuses it unless Check allows it. Use it so DNS rebinding cannot change the address after
// the check.
func (p *Policy) Control(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return ErrForbidden
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return ErrForbidden
	}
	return p.Check(ap.Addr())
}
