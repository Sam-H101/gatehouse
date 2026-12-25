package authn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"example.com/gatehouse/internal/core"
)

func TestAtOnce(t *testing.T) {
	var a AtOnce
	person, robotAlone := &core.Principal{UserID: alice}, &core.Principal{AgentID: robot}
	withToken := &core.Principal{UserID: alice, AgentID: helper, Credential: core.APIToken}
	take := func(p *core.Principal, slow bool, n int) (leave []func()) {
		t.Helper()
		for range n {
			f, err := a.Enter(t.Context(), p, slow, 0)
			if err != nil {
				t.Fatal(err)
			}
			leave = append(leave, f)
		}
		return leave
	}
	refused := func(what string, p *core.Principal, slow bool) {
		t.Helper()
		if _, err := a.Enter(t.Context(), p, slow, 0); !core.Is(err, core.Limited) || core.Public(err).RetryAfter <= 0 {
			t.Errorf("%s: %v", what, err)
		}
	}
	running := take(person, true, slowAtOnce)
	refused("one more that is slow", person, true)
	refused("the same person with a token", withToken, true)
	running = append(running, take(withToken, false, atOnce-slowAtOnce)...)
	refused("one more", person, false)
	others := take(robotAlone, false, atOnce)
	refused("an agent on its own", robotAlone, false)
	running[0]()
	for _, f := range append(take(person, true, 1), append(others, running[1:]...)...) {
		f()
	}
	if len(a.callers) != 0 {
		t.Errorf("%d callers are still counted", len(a.callers))
	}
}

func TestPagesWaitForEachOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var a AtOnce
		var mu sync.Mutex
		codes, most, now := map[int]int{}, 0, 0
		takes := time.Second
		h := a.Pages(func(w http.ResponseWriter, _ *http.Request, err error) {
			w.WriteHeader(map[bool]int{true: http.StatusTooManyRequests, false: http.StatusTeapot}[core.Is(err, core.Limited)])
		})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			mu.Lock()
			now++
			most = max(most, now)
			mu.Unlock()
			time.Sleep(takes)
			mu.Lock()
			now--
			mu.Unlock()
		}))
		send := func(n int, p *core.Principal) time.Duration {
			clear(codes)
			most = 0
			begin := time.Now()
			var wg sync.WaitGroup
			for range n {
				wg.Go(func() {
					r := httptest.NewRequest(http.MethodGet, "/audit", nil)
					if p != nil {
						r = r.WithContext(core.WithPrincipal(r.Context(), p))
					}
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, r)
					mu.Lock()
					codes[rec.Code]++
					mu.Unlock()
				})
			}
			wg.Wait()
			return time.Since(begin)
		}
		alicesPages := &core.Principal{UserID: alice, Credential: core.Session}
		if took := send(25, alicesPages); codes[200] != 25 || most != atOnce || took != 3*time.Second {
			t.Errorf("all tabs of a browser: %v, %d at once, %v", codes, most, took)
		}
		takes = 10 * time.Second // a page that is slow, asked for again and again
		if took := send(100, alicesPages); codes[200] != atOnce || codes[429] != 90 || most != atOnce || took != takes {
			t.Errorf("slow pages: %v, %d at once, %v", codes, most, took)
		}
		if send(60, nil); codes[200] != 60 {
			t.Errorf("visitors: %v", codes)
		}
		// Whoever goes away while waiting leaves nothing behind.
		ctx, cancel := context.WithCancel(t.Context())
		var leave []func()
		for range atOnce {
			f, err := a.Enter(ctx, alicesPages, false, 0)
			if err != nil {
				t.Fatal(err)
			}
			leave = append(leave, f)
		}
		time.AfterFunc(time.Second, cancel)
		begin := time.Now()
		if _, err := a.Enter(ctx, alicesPages, false, time.Hour); err == nil || time.Since(begin) != time.Second {
			t.Errorf("%v after %v", err, time.Since(begin))
		}
		for _, f := range leave {
			f()
		}
		if len(a.callers) != 0 {
			t.Errorf("%d callers are still counted", len(a.callers))
		}
	})
}
