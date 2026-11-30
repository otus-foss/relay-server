package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	r.Counter("relay_b_total", "B.").Add(3)
	r.CounterWith("relay_a_total", "A.", "reason", "port").Inc()
	r.CounterWith("relay_a_total", "A.", "reason", "auth").Inc()
	r.CounterWith("relay_a_total", "A.", "reason", "auth").Inc()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	want := `# HELP relay_a_total A.
# TYPE relay_a_total counter
relay_a_total{reason="auth"} 2
relay_a_total{reason="port"} 1
# HELP relay_b_total B.
# TYPE relay_b_total counter
relay_b_total 3
`
	if got := rec.Body.String(); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Error("content type")
	}
}

func TestLabelMismatchPanics(t *testing.T) {
	r := NewRegistry()
	r.Counter("x_total", "X.")
	defer func() {
		if recover() == nil {
			t.Error("no panic")
		}
	}()
	r.CounterWith("x_total", "X.", "reason", "a")
}

func TestEscapingAndZeroRegistry(t *testing.T) {
	var r Registry
	r.CounterWith("e_total", "Line\\one\ntwo.", "reason", "a\"b\\c\nd").Inc()
	var sb strings.Builder
	n, err := r.WriteTo(&sb)
	if err != nil || int(n) != sb.Len() {
		t.Fatalf("WriteTo = %d, %v (len %d)", n, err, sb.Len())
	}
	want := "# HELP e_total Line\\\\one\\ntwo.\n# TYPE e_total counter\ne_total{reason=\"a\\\"b\\\\c\\nd\"} 1\n"
	if sb.String() != want {
		t.Errorf("got %q, want %q", sb.String(), want)
	}
}

func TestValueWithoutLabelPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("no panic")
		}
	}()
	NewRegistry().CounterWith("x_total", "X.", "", "a")
}

func TestConcurrentUse(t *testing.T) {
	r := NewRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				r.CounterWith("c_total", "C.", "reason", "x").Inc()
				_, _ = r.WriteTo(io.Discard)
			}
		}()
	}
	wg.Wait()
	if got := r.CounterWith("c_total", "C.", "reason", "x").Value(); got != 1600 {
		t.Errorf("count = %d", got)
	}
}
