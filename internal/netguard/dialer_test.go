package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type fakeResolver struct {
	addrs map[string][]string
	err   error
	block bool
	calls atomic.Int32
	names []string
}

func (r *fakeResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	r.names = append(r.names, host)
	if r.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if r.err != nil {
		return nil, r.err
	}
	var out []netip.Addr
	for _, s := range r.addrs[host] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

func listen(t *testing.T) (*net.TCPListener, uint16) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return l.(*net.TCPListener), uint16(l.Addr().(*net.TCPAddr).Port)
}

var loopbackAllowed = &Policy{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}

func TestDialLiteralAndName(t *testing.T) {
	_, port := listen(t)
	r := &fakeResolver{addrs: map[string][]string{"img.test.": {"127.0.0.1"}}}
	d := &Dialer{Policy: loopbackAllowed, Resolver: r, Port: port}
	for _, host := range []string{"127.0.0.1", "::ffff:127.0.0.1", "img.test", "img.test."} {
		c, err := d.Dial(context.Background(), host)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		_ = c.Close()
	}
	for _, n := range r.names {
		if !strings.HasSuffix(n, ".") || strings.HasSuffix(n, "..") {
			t.Errorf("lookup of %q is not one fully qualified name", n)
		}
	}
}

func TestDialForbidden(t *testing.T) {
	_, port := listen(t)
	r := &fakeResolver{addrs: map[string][]string{
		"private.test.": {"10.0.0.1"},
		"mixed.test.":   {"127.0.0.1", "10.0.0.1"},
		"zoned.test.":   {"fe80::1%lo"},
		"meta.test.":    {"169.254.169.254"},
		// Unmap drops the zone of an IPv4-mapped address; the zone must be refused first.
		"zonedmapped.test.": {"::ffff:127.0.0.1%eth0"},
		"zonedv4.test.":     {"127.0.0.1", "::ffff:127.0.0.1%lo"},
	}}
	d := &Dialer{Policy: loopbackAllowed, Resolver: r, Port: port}
	for _, host := range []string{"10.0.0.1", "169.254.169.254", "private.test", "mixed.test", "zoned.test", "meta.test",
		"zonedmapped.test", "zonedv4.test", "::ffff:127.0.0.1%eth0", "::1%lo"} {
		if _, err := d.Dial(context.Background(), host); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: got %v", host, err)
		}
	}
	// Without Allow, loopback is refused too.
	d.Policy = nil
	if _, err := d.Dial(context.Background(), "127.0.0.1"); !errors.Is(err, ErrForbidden) {
		t.Errorf("loopback: %v", err)
	}
}

func TestDialResolveErrors(t *testing.T) {
	d := &Dialer{Resolver: &fakeResolver{err: errors.New("nxdomain")}}
	for _, host := range []string{"x.test", "", "a b", "[::1]", "a%b"} {
		if _, err := d.Dial(context.Background(), host); !errors.Is(err, ErrResolve) {
			t.Errorf("%q: got %v", host, err)
		}
	}
	d.Resolver = &fakeResolver{addrs: map[string][]string{}}
	if _, err := d.Dial(context.Background(), "empty.test"); !errors.Is(err, ErrResolve) {
		t.Errorf("empty: got %v", err)
	}
	d.Resolver = &fakeResolver{block: true}
	d.Timeout = 50 * time.Millisecond
	if _, err := d.Dial(context.Background(), "slow.test"); !errors.Is(err, ErrTimeout) {
		t.Errorf("slow: got %v", err)
	}
	// A caller that cancels is not a timeout (504), only the dial timeout is.
	d.Timeout = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.Dial(ctx, "slow.test"); !errors.Is(err, ErrResolve) {
		t.Errorf("cancelled: got %v", err)
	}
}

func TestDialRefusedAndFallback(t *testing.T) {
	_, port := listen(t)
	// A port with nothing listening: take one and close it.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := uint16(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()

	d := &Dialer{Policy: loopbackAllowed, Port: dead}
	if _, err := d.Dial(context.Background(), "127.0.0.1"); !errors.Is(err, ErrUnreachable) {
		t.Errorf("refused: got %v", err)
	}

	// The first address refuses, the second accepts: 127.0.0.2 has no listener on port, but
	// 127.0.0.1 does. Only Linux routes all of 127.0.0.0/8 to loopback by default; elsewhere
	// 127.0.0.2 may not refuse at once, and the attempt would take the dial timeout.
	if runtime.GOOS != "linux" {
		t.Skip("fallback needs 127.0.0.2 on loopback, which only Linux has by default")
	}
	r := &fakeResolver{addrs: map[string][]string{"two.test.": {"127.0.0.2", "127.0.0.1", "127.0.0.3"}}}
	d = &Dialer{Policy: loopbackAllowed, Resolver: r, Port: port, MaxAddrs: 2}
	c, err := d.Dial(context.Background(), "two.test")
	if err != nil {
		t.Fatalf("fallback: %v", err)
	}
	_ = c.Close()

	// MaxAddrs stops before the address that works.
	d.MaxAddrs = 1
	if _, err := d.Dial(context.Background(), "two.test"); !errors.Is(err, ErrUnreachable) {
		t.Errorf("max addrs: got %v", err)
	}
}

func TestControlChecksPort(t *testing.T) {
	d := &Dialer{Policy: loopbackAllowed, Port: 443}
	ctl := d.control(443)
	if err := ctl("tcp", "127.0.0.1:443", nil); err != nil {
		t.Error(err)
	}
	for _, a := range []string{"127.0.0.1:80", "8.8.8.8:22", "nonsense", "10.0.0.1:443", "[::ffff:127.0.0.1%eth0]:443", "[::1%lo]:443"} {
		if err := ctl("tcp", a, nil); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v", a, err)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestClassify(t *testing.T) {
	bg := context.Background()
	expired, cancel := context.WithDeadline(bg, time.Now().Add(-time.Second))
	defer cancel()
	cases := []struct {
		ctx  context.Context
		err  error
		want error
	}{
		{bg, nil, ErrUnreachable},
		{bg, &net.OpError{Op: "dial", Err: ErrForbidden}, ErrForbidden},
		{expired, errors.New("x"), ErrTimeout},
		{bg, context.DeadlineExceeded, ErrTimeout},
		{bg, &net.OpError{Op: "dial", Err: timeoutErr{}}, ErrTimeout},
		{bg, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, ErrUnreachable},
		{bg, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}, ErrUnreachable},
	}
	for i, c := range cases {
		if got := classify(c.ctx, c.err); !errors.Is(got, c.want) {
			t.Errorf("%d: got %v want %v", i, got, c.want)
		}
	}
}

func TestDialErrorsNameNothing(t *testing.T) {
	d := &Dialer{Resolver: &fakeResolver{err: &net.DNSError{Name: "secret.example", Err: "no such host"}}}
	_, err := d.Dial(context.Background(), "secret.example")
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("error leaks the destination: %v", err)
	}
}
