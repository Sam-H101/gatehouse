package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A repository whose old success is still shown, but that never syncs again, must not count as one that works.
func TestSyncsWantsANewSuccess(t *testing.T) {
	old := time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC)
	for name, x := range map[string]struct {
		succeeded func(requests int64) time.Time
		want      string
	}{
		"it goes on":  {func(n int64) time.Time { return old.Add(time.Duration(n) * time.Second) }, ""},
		"it is stuck": {func(int64) time.Time { return old }, "no sync has succeeded"},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int64
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					if requests.Add(1)%3 == 0 { // the datanode is away
						http.Error(w, "away", http.StatusServiceUnavailable)
					}
					return
				}
				fmt.Fprintf(w, `{"sync":{"state":"ok","succeeded_at":%q}}`, x.succeeded(requests.Load()).Format(time.RFC3339))
			}))
			defer s.Close()
			var out strings.Builder
			err := syncs(t.Context(), []*rest{{gateway: s.URL, client: s.Client()}}, "handbook", 40*time.Millisecond, time.Second, &out)
			if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
				t.Errorf("%v\n%s", err, out.String())
			}
		})
	}
}
