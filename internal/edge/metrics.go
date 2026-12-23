package edge

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// counters count requests per resource, for Prometheus.
type counters struct {
	mu     sync.Mutex
	http   map[[3]string]uint64 // org, resource, status class
	denied map[[2]string]uint64 // org, resource
}

func (c *counters) countHTTP(org, resource string, status int) {
	class := fmt.Sprintf("%dxx", status/100)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.http == nil {
		c.http = map[[3]string]uint64{}
	}
	c.http[[3]string{org, resource, class}]++
}

func (c *counters) countDenied(org, resource string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.denied == nil {
		c.denied = map[[2]string]uint64{}
	}
	c.denied[[2]string{org, resource}]++
}

// LabelValue escapes a Prometheus label value.
func LabelValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// WriteMetrics writes the edge's counters in the Prometheus text format.
func (e *Edge) WriteMetrics(w io.Writer) {
	e.counters.mu.Lock()
	type line struct {
		key string
		n   uint64
	}
	var reqs, denied []line
	for k, n := range e.counters.http {
		reqs = append(reqs, line{fmt.Sprintf(`org="%s",resource="%s",code="%s"`, LabelValue(k[0]), LabelValue(k[1]), k[2]), n})
	}
	for k, n := range e.counters.denied {
		denied = append(denied, line{fmt.Sprintf(`org="%s",resource="%s"`, LabelValue(k[0]), LabelValue(k[1])), n})
	}
	e.counters.mu.Unlock()
	sort.Slice(reqs, func(i, j int) bool { return reqs[i].key < reqs[j].key })
	sort.Slice(denied, func(i, j int) bool { return denied[i].key < denied[j].key })
	fmt.Fprintln(w, "# HELP st_edge_http_requests_total HTTP requests to resources on this edge, by status class.")
	fmt.Fprintln(w, "# TYPE st_edge_http_requests_total counter")
	for _, l := range reqs {
		fmt.Fprintf(w, "st_edge_http_requests_total{%s} %d\n", l.key, l.n)
	}
	fmt.Fprintln(w, "# HELP st_edge_access_denied_total Requests refused by a resource's rules or policies.")
	fmt.Fprintln(w, "# TYPE st_edge_access_denied_total counter")
	for _, l := range denied {
		fmt.Fprintf(w, "st_edge_access_denied_total{%s} %d\n", l.key, l.n)
	}
}
