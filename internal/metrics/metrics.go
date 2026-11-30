// Package metrics keeps the relay's counters and writes them in the Prometheus text format.
// Counters only. Labels are fixed strings chosen in code, never client addresses, host names or
// tokens.
package metrics

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Counter only goes up.
type Counter struct{ v atomic.Uint64 }

// Inc adds one.
func (c *Counter) Inc() { c.v.Add(1) }

// Add adds n.
func (c *Counter) Add(n uint64) { c.v.Add(n) }

// Value returns the current count.
func (c *Counter) Value() uint64 { return c.v.Load() }

type family struct {
	help   string
	label  string
	series map[string]*Counter
}

// Registry holds named counters.
type Registry struct {
	mu       sync.Mutex
	families map[string]*family
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{families: map[string]*family{}} }

// Default is the registry the relay serves.
var Default = NewRegistry()

// Counter returns the counter name, creating it with help on first use.
func (r *Registry) Counter(name, help string) *Counter {
	return r.CounterWith(name, help, "", "")
}

// CounterWith returns the counter name{label="value"}. label and value must be constants from
// code, never request data. An empty label means an unlabelled counter and needs an empty value.
func (r *Registry) CounterWith(name, help, label, value string) *Counter {
	if label == "" && value != "" {
		panic("metrics: " + name + " has a value but no label")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.families == nil {
		r.families = map[string]*family{}
	}
	f, ok := r.families[name]
	if !ok {
		f = &family{help: help, label: label, series: map[string]*Counter{}}
		r.families[name] = f
	}
	if f.label != label {
		panic("metrics: " + name + " used with two label names")
	}
	c, ok := f.series[value]
	if !ok {
		c = &Counter{}
		f.series[value] = c
	}
	return c
}

var (
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	valueEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)

// WriteTo writes every counter in the Prometheus text format. It formats under the lock and
// writes after releasing it, so a slow reader never blocks the relay.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	var buf bytes.Buffer
	r.mu.Lock()
	names := make([]string, 0, len(r.families))
	for n := range r.families {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f := r.families[n]
		fmt.Fprintf(&buf, "# HELP %s %s\n# TYPE %s counter\n", n, helpEscaper.Replace(f.help), n)
		values := make([]string, 0, len(f.series))
		for v := range f.series {
			values = append(values, v)
		}
		sort.Strings(values)
		for _, v := range values {
			if f.label == "" {
				fmt.Fprintf(&buf, "%s %d\n", n, f.series[v].Value())
			} else {
				fmt.Fprintf(&buf, "%s{%s=\"%s\"} %d\n", n, f.label, valueEscaper.Replace(v), f.series[v].Value())
			}
		}
	}
	r.mu.Unlock()
	return buf.WriteTo(w)
}

// Handler serves the registry.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = r.WriteTo(w)
	})
}
