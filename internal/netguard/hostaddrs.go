package netguard

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// HostAddrs is a refreshed snapshot of the machine's own interface addresses. It is safe for
// concurrent use. A nil *HostAddrs contains nothing.
type HostAddrs struct {
	source func() ([]netip.Addr, error)
	set    atomic.Pointer[map[netip.Addr]struct{}]
}

// NewHostAddrs returns a HostAddrs that reads addresses from source, or from InterfaceAddrs when
// source is nil. It holds no addresses until the first Refresh.
func NewHostAddrs(source func() ([]netip.Addr, error)) *HostAddrs {
	if source == nil {
		source = InterfaceAddrs
	}
	return &HostAddrs{source: source}
}

// Refresh reads the addresses again. On error the previous snapshot stays in use.
func (h *HostAddrs) Refresh() error {
	addrs, err := h.source()
	if err != nil {
		return err
	}
	set := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		if a.IsValid() {
			set[a.Unmap().WithZone("")] = struct{}{}
		}
	}
	h.set.Store(&set)
	return nil
}

// DefaultHostRefresh is the refresh interval Run uses when given none.
const DefaultHostRefresh = time.Minute

// Run refreshes every interval (DefaultHostRefresh if interval is not positive) until ctx is
// done. If no Refresh has succeeded yet, it refreshes once right away. Errors keep the previous
// snapshot.
func (h *HostAddrs) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultHostRefresh
	}
	if h.set.Load() == nil {
		_ = h.Refresh()
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = h.Refresh()
		}
	}
}

// Contains reports whether a is one of the host's addresses.
func (h *HostAddrs) Contains(a netip.Addr) bool {
	if h == nil {
		return false
	}
	set := h.set.Load()
	if set == nil {
		return false
	}
	_, ok := (*set)[a.Unmap().WithZone("")]
	return ok
}

// InterfaceAddrs returns the addresses of the machine's network interfaces, without loopback
// addresses. Loopback is refused by the built-in rules already; leaving it out lets a test
// configuration reach a local fake upstream with Allow 127.0.0.0/8.
func InterfaceAddrs() ([]netip.Addr, error) {
	ifas, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	return addrsFromNet(ifas), nil
}

func addrsFromNet(ifas []net.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(ifas))
	for _, ifa := range ifas {
		var ip net.IP
		switch v := ifa.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		a = a.Unmap()
		if a.IsLoopback() {
			continue
		}
		out = append(out, a)
	}
	return out
}
