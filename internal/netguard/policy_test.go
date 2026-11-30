package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// refused lists addresses the built-in rules must refuse, by range.
var refused = map[string][]string{
	"this network 0/8":         {"0.0.0.0", "0.1.2.3", "0.255.255.255"},
	"RFC 1918 10/8":            {"10.0.0.1", "10.255.255.255"},
	"CGNAT 100.64/10":          {"100.64.0.1", "100.127.255.254"},
	"loopback 127/8":           {"127.0.0.1", "127.255.255.254", "127.1.2.3"},
	"link-local 169.254/16":    {"169.254.0.1", "169.254.255.255"},
	"RFC 1918 172.16/12":       {"172.16.0.1", "172.31.255.255"},
	"IETF 192.0.0/24":          {"192.0.0.1", "192.0.0.9", "192.0.0.170"},
	"TEST-NET-1":               {"192.0.2.1"},
	"6to4 relay anycast":       {"192.88.99.1"},
	"RFC 1918 192.168/16":      {"192.168.0.1", "192.168.255.255"},
	"benchmarking 198.18/15":   {"198.18.0.1", "198.19.255.255"},
	"TEST-NET-2":               {"198.51.100.7"},
	"TEST-NET-3":               {"203.0.113.9"},
	"multicast 224/4":          {"224.0.0.1", "239.255.255.255"},
	"reserved 240/4":           {"240.0.0.1", "254.1.1.1"},
	"broadcast":                {"255.255.255.255"},
	"metadata v4":              {"169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "192.0.0.192"},
	"mapped private":           {"::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254"},
	"v6 unspecified":           {"::"},
	"v6 loopback":              {"::1"},
	"IPv4-compatible ::/96":    {"::8.8.8.8", "::1.1.1.1", "::127.0.0.1"},
	"discard 100::/64":         {"100::1"},
	"dummy 100:0:0:1::/64":     {"100:0:0:1::1"},
	"NAT64 local 64:ff9b:1::":  {"64:ff9b:1::808:808", "64:ff9b:1:ffff::1"},
	"NAT64 of private":         {"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::c0a8:101"},
	"IETF 2001::/23":           {"2001:1::1", "2001:3::1", "2001:4:112::1", "2001:1ff::1"},
	"benchmarking 2001:2::/48": {"2001:2::1"},
	"ORCHID 2001:10::/28":      {"2001:10::1", "2001:1f::1"},
	"ORCHIDv2 2001:20::/28":    {"2001:20::1", "2001:2f::1"},
	"doc 2001:db8::/32":        {"2001:db8::1", "2001:db8:ffff::1"},
	"doc 3fff::/20":            {"3fff::1", "3fff:fff::1"},
	"6to4 of private":          {"2002:a00:1::1", "2002:7f00:1::", "2002:a9fe:a9fe::1", "2002:c0a8:101::"},
	"6to4 of reserved":         {"2002:e000:1::1", "2002::1", "2002:ffff:ffff::1"},
	// Teredo: server in bits 32..63, client is the low 32 bits XOR 0xffffffff.
	"Teredo private server":  {"2001:0:a00:1:8000:f227:f7f7:f7f7"},
	"Teredo private client":  {"2001:0:808:808:8000:f227:f5ff:fffe"}, // client 10.0.0.1
	"Teredo loopback client": {"2001:0:808:808::80ff:fffe"},          // client 127.0.0.1
	"SRv6 5f00::/16":         {"5f00::1"},
	"ULA fc00::/7":           {"fc00::1", "fd12:3456::1", "fdff:ffff::1"},
	"site-local fec0::/10":   {"fec0::1", "feff::1"},
	"link-local fe80::/10":   {"fe80::1", "febf::1"},
	"multicast ff00::/8":     {"ff02::1", "ff0e::1"},
	"metadata v6":            {"fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "fe80::a9fe:a9fe"},
	"outside 2000::/3":       {"4000::1", "1000::1", "8000::1", "e000::1"},
}

// allowed lists public addresses that must pass.
var allowed = []string{
	"8.8.8.8", "1.1.1.1", "93.184.216.34", "100.63.255.255", "100.128.0.0", "172.15.255.255",
	"172.32.0.0", "192.0.1.255", "192.0.3.0", "192.88.98.255", "192.31.196.1", "192.52.193.1",
	"192.175.48.1", "198.17.255.255", "198.20.0.0", "223.255.255.255", "11.0.0.1",
	"::ffff:8.8.8.8",
	"2606:4700::1111", "2a00:1450:4001::1", "2001:200::1", "2620:4f:8000::1", "3ffe::1",
	"2c0f:fb50::1",
	"64:ff9b::808:808",          // NAT64 of 8.8.8.8
	"2002:808:808::1",           // 6to4 of 8.8.8.8
	"2001:0:808:808::f7f7:f7f7", // Teredo server 8.8.8.8, client 8.8.8.8
}

func TestBuiltinRefused(t *testing.T) {
	var p *Policy
	for name, addrs := range refused {
		for _, s := range addrs {
			if err := p.Check(netip.MustParseAddr(s)); !errors.Is(err, ErrForbidden) {
				t.Errorf("%s: %s allowed", name, s)
			}
		}
	}
}

func TestBuiltinAllowed(t *testing.T) {
	p := &Policy{}
	for _, s := range allowed {
		if err := p.Check(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s refused", s)
		}
	}
}

func TestInvalidAndZoned(t *testing.T) {
	for _, a := range []netip.Addr{
		{},
		netip.MustParseAddr("2606:4700::1111%eth0"),
		netip.MustParseAddr("fe80::1%eth0"),
	} {
		if (&Policy{}).Check(a) == nil {
			t.Errorf("%v allowed", a)
		}
	}
}

func TestEmbeddedV4(t *testing.T) {
	cases := map[string][]string{
		"64:ff9b::c000:221":                    {"192.0.2.33"},
		"2002:c000:221::1":                     {"192.0.2.33"},
		"2001:0:4136:e378:8000:63bf:3fff:fdd2": {"65.54.227.120", "192.0.2.45"},
		"2606:4700::1":                         nil,
		"8.8.8.8":                              nil,
	}
	for in, want := range cases {
		got := embeddedV4(netip.MustParseAddr(in))
		if len(got) != len(want) {
			t.Errorf("%s: got %v want %v", in, got, want)
			continue
		}
		for i := range got {
			if got[i].String() != want[i] {
				t.Errorf("%s: got %v want %v", in, got, want)
			}
		}
	}
}

func TestOperatorLists(t *testing.T) {
	host := NewHostAddrs(func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.4.4"), netip.MustParseAddr("2606:4700::64")}, nil
	})
	if err := host.Refresh(); err != nil {
		t.Fatal(err)
	}
	p := &Policy{
		SelfAddrs: []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")},
		Deny:      []netip.Prefix{netip.MustParsePrefix("1.0.0.0/24"), netip.MustParsePrefix("::ffff:4.4.0.0/112")},
		Allow: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("169.254.0.0/16"),
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("fd00::/8"),
			netip.MustParsePrefix("fe80::/10"),
		},
		Host: host,
	}
	cases := map[string]bool{
		"127.0.0.1":          true,  // widened by Allow
		"::ffff:127.0.0.1":   true,  // mapped, widened by Allow
		"10.1.2.3":           true,  // widened by Allow
		"fd00::1":            true,  // widened by Allow
		"2002:a01:203::":     true,  // 6to4 of 10.1.2.3, embedded widened by Allow
		"9.9.9.9":            false, // SelfAddrs beats Allow
		"1.0.0.7":            false, // Deny beats Allow
		"4.4.1.1":            false, // mapped Deny prefix matches IPv4
		"2002:101:107::":     true,  // 6to4 of 1.1.1.7, not denied
		"2002:100:7::":       false, // 6to4 of denied 1.0.0.7
		"64:ff9b::909:909":   false, // NAT64 of SelfAddrs
		"8.8.4.4":            false, // host interface
		"::ffff:8.8.4.4":     false, // host interface, mapped
		"2606:4700::64":      false, // host interface
		"169.254.169.254":    false, // metadata beats Allow
		"169.254.1.1":        false, // link-local beats Allow
		"fd00:ec2::254":      false, // metadata beats Allow
		"fe80::1":            false, // link-local beats Allow
		"64:ff9b::a9fe:a9fe": false, // NAT64 of metadata
		"8.8.8.8":            true,
	}
	for s, want := range cases {
		err := p.Check(netip.MustParseAddr(s))
		if (err == nil) != want {
			t.Errorf("%s: err=%v, want allowed=%v", s, err, want)
		}
	}
}

func TestPrefixContainsInvalid(t *testing.T) {
	if prefixContains(netip.Prefix{}, netip.MustParseAddr("8.8.8.8")) {
		t.Error("invalid prefix matched")
	}
	// Unmasked prefixes still match.
	if !prefixContains(netip.PrefixFrom(netip.MustParseAddr("10.1.2.3"), 8), netip.MustParseAddr("10.9.9.9")) {
		t.Error("unmasked prefix did not match")
	}
}

func TestControl(t *testing.T) {
	p := &Policy{}
	cases := []struct {
		network, address string
		ok               bool
	}{
		{"tcp", "8.8.8.8:443", true},
		{"tcp4", "8.8.8.8:443", true},
		{"tcp6", "[2606:4700::1111]:443", true},
		{"tcp6", "[::ffff:8.8.8.8]:443", true},
		{"tcp", "127.0.0.1:443", false},
		{"tcp6", "[::1]:443", false},
		{"tcp6", "[fe80::1%eth0]:443", false},
		{"tcp6", "[2606:4700::1111%eth0]:443", false},
		{"udp", "8.8.8.8:443", false},
		{"tcp", "8.8.8.8", false},
		{"tcp", "dns.google:443", false},
		{"tcp", "", false},
	}
	for _, c := range cases {
		err := p.Control(c.network, c.address, nil)
		if (err == nil) != c.ok {
			t.Errorf("Control(%q, %q) = %v", c.network, c.address, err)
		}
	}
}

func TestHostAddrs(t *testing.T) {
	var nilHost *HostAddrs
	if nilHost.Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Error("nil contains")
	}
	calls := 0
	h := NewHostAddrs(func() ([]netip.Addr, error) {
		calls++
		if calls == 2 {
			return nil, errors.New("boom")
		}
		return []netip.Addr{netip.MustParseAddr("::ffff:8.8.8.8"), {}, netip.MustParseAddr("fe80::1%eth0")}, nil
	})
	if h.Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Error("contains before refresh")
	}
	if err := h.Refresh(); err != nil {
		t.Fatal(err)
	}
	if !h.Contains(netip.MustParseAddr("8.8.8.8")) || !h.Contains(netip.MustParseAddr("fe80::1")) {
		t.Error("missing address")
	}
	if err := h.Refresh(); err == nil {
		t.Fatal("no error")
	}
	if !h.Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Error("failed refresh dropped the snapshot")
	}
}

func TestInterfaceAddrs(t *testing.T) {
	addrs, err := InterfaceAddrs()
	if err != nil {
		t.Skip("no interfaces:", err)
	}
	for _, a := range addrs {
		if a.IsLoopback() || a.Is4In6() {
			t.Errorf("unexpected %v", a)
		}
	}
	h := NewHostAddrs(nil)
	if err := h.Refresh(); err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if !h.Contains(a) {
			t.Errorf("host set misses %v", a)
		}
	}
}

func TestAddrsFromNet(t *testing.T) {
	got := addrsFromNet([]net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("203.0.113.5"), Mask: net.CIDRMask(24, 32)},
		&net.IPAddr{IP: net.ParseIP("2001:db8::5")},
		&net.IPAddr{IP: net.IP{1, 2}},
		&net.TCPAddr{IP: net.ParseIP("8.8.8.8")},
		&net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
	})
	if len(got) != 2 || got[0].String() != "203.0.113.5" || got[1].String() != "2001:db8::5" {
		t.Errorf("got %v", got)
	}
}

func FuzzPolicy(f *testing.F) {
	for _, addrs := range refused {
		for _, s := range addrs {
			f.Add(netip.MustParseAddr(s).AsSlice(), uint16(443))
		}
	}
	for _, s := range allowed {
		f.Add(netip.MustParseAddr(s).AsSlice(), uint16(443))
	}
	f.Add([]byte{}, uint16(0))
	host := NewHostAddrs(func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.4.4")}, nil
	})
	_ = host.Refresh()
	policies := []*Policy{nil, {}, {
		Deny:  []netip.Prefix{netip.MustParsePrefix("1.0.0.0/8")},
		Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("fc00::/7")},
		Host:  host,
	}}
	f.Fuzz(func(t *testing.T, b []byte, port uint16) {
		a, ok := netip.AddrFromSlice(b)
		for _, p := range policies {
			err := p.Check(a)
			if !ok {
				if err == nil {
					t.Fatalf("invalid address allowed")
				}
				continue
			}
			if err != nil && !errors.Is(err, ErrForbidden) {
				t.Fatalf("unexpected error %v", err)
			}
			// The Control hook sees the same decision for the formatted address.
			cerr := p.Control("tcp", netip.AddrPortFrom(a, port).String(), nil)
			if (err == nil) != (cerr == nil) {
				t.Fatalf("Check and Control disagree on %v: %v vs %v", a, err, cerr)
			}
			// Unmapping never changes the decision.
			if (p.Check(a.Unmap()) == nil) != (err == nil) {
				t.Fatalf("mapped and unmapped disagree on %v", a)
			}
			if err == nil {
				u := a.Unmap()
				if !u.IsGlobalUnicast() || u.IsPrivate() || u.IsLoopback() || u.IsLinkLocalUnicast() {
					if p == nil || len(p.Allow) == 0 {
						t.Fatalf("non-public %v allowed", a)
					}
				}
				if alwaysAddr(u) {
					t.Fatalf("always-refused %v allowed", a)
				}
			}
		}
	})
}

func alwaysAddr(a netip.Addr) bool {
	return containsAny(alwaysRefused, a)
}

func TestHostAddrsRun(t *testing.T) {
	var calls atomic.Int32
	h := NewHostAddrs(func() ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		h.Run(ctx, time.Millisecond)
		close(done)
	}()
	for calls.Load() < 3 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if !h.Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Error("not refreshed")
	}
}

func TestHostAddrsRunRefreshesAtOnce(t *testing.T) {
	refreshed := make(chan struct{}, 1)
	h := NewHostAddrs(func() ([]netip.Addr, error) {
		select {
		case refreshed <- struct{}{}:
		default:
		}
		return []netip.Addr{netip.MustParseAddr("8.8.4.4")}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		// A zero interval takes the default; the first refresh does not wait for it.
		h.Run(ctx, 0)
		close(done)
	}()
	select {
	case <-refreshed:
	case <-time.After(5 * time.Second):
		t.Fatal("no refresh at start")
	}
	cancel()
	<-done
	if !h.Contains(netip.MustParseAddr("8.8.4.4")) {
		t.Error("not refreshed")
	}
}
