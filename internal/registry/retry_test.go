package registry

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGetRetries(t *testing.T) {
	var statuses []int
	var after string
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		status := statuses[min(calls, len(statuses)-1)]
		calls++
		if after != "" {
			w.Header().Set("Retry-After", after)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("body"))
	}))
	t.Cleanup(srv.Close)
	for _, c := range []struct {
		name     string
		statuses []int
		after    string
		calls    int
		ok       bool
	}{
		{"busy twice", []int{429, 503, 200}, "", 3, true},
		{"busy for good", []int{502}, "", maxTries, false},
		{"says now", []int{429, 200}, "0", 2, true},
		{"says much later", []int{429, 200}, "3600", 1, false},
		{"refused", []int{403, 200}, "", 1, false},
		{"missing", []int{404, 200}, "", 1, false},
	} {
		statuses, after, calls = c.statuses, c.after, 0
		cl := &Client{HTTP: srv.Client(), Backoff: time.Millisecond}
		body, err := cl.get(ctx, srv.URL)
		if calls != c.calls || (err == nil) != c.ok || c.ok && string(body) != "body" {
			t.Errorf("%s: %d calls, %q %v", c.name, calls, body, err)
		}
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for h, want := range map[string]time.Duration{"": 0, "7": 7 * time.Second, "-1": 0, "Thu, 10 Dec 2026 12:00:30 GMT": 30 * time.Second, "soon": 0} {
		if got := retryAfter(h, now); got != want {
			t.Errorf("Retry-After %q: %s", h, got)
		}
	}
	if err := error(&busyError{"x", 429, 0}); err.Error() != "x: HTTP 429" || errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}
