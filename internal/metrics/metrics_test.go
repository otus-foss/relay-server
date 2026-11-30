package metrics

import (
	"net/http/httptest"
	"strings"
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
