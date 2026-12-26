package kv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/testutil/testdb"
)

var (
	ops  = uuid.MustParse("00000000-0000-7000-8000-000000000001")
	shop = uuid.MustParse("00000000-0000-7000-8000-000000000002")
)

func database(t *testing.T, limits Limits) (*Store, *testdb.DB) {
	t.Helper()
	d := testdb.New(t)
	for _, q := range []string{
		"INSERT INTO policy.projects (id, slug, name) VALUES ('" + ops.String() + "', 'p', 'P')",
		"INSERT INTO code.collections (id, project_id, slug, name) VALUES ('" + ops.String() + "', '" + ops.String() + "', 'ops', 'Ops'), ('" + shop.String() + "', '" + ops.String() + "', 'shop', 'Shop')",
	} {
		if _, err := d.Pool.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	return New(d.Pool, limits), d
}

// both runs a test with the real store and with the one for test runs. forward lets time pass for the values that are stored.
func both(t *testing.T, limits Limits, f func(t *testing.T, v Values, forward func(time.Duration))) {
	t.Run("database", func(t *testing.T) {
		s, d := database(t, limits)
		f(t, s.Of(ops), func(by time.Duration) {
			if _, err := d.Pool.Exec(t.Context(), "UPDATE code.kv SET expires_at = expires_at - $1::bigint * interval '1 millisecond'", by.Milliseconds()); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("memory", func(t *testing.T) {
		m, err := NewMemory(limits, nil)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		m.now = func() time.Time { return now }
		f(t, m, func(by time.Duration) { now = now.Add(by) })
	})
}

func value(s string) json.RawMessage { return json.RawMessage(s) }

func TestValues(t *testing.T) {
	both(t, Limits{10, 1000}, func(t *testing.T, v Values, forward func(time.Duration)) {
		ctx := t.Context()
		get := func(key string) string {
			t.Helper()
			b, err := v.Get(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		set := func(key, val string, ttl time.Duration) {
			t.Helper()
			if err := v.Set(ctx, key, value(val), ttl); err != nil {
				t.Fatal(err)
			}
		}
		if got := get("a"); got != "" {
			t.Errorf("nothing was stored: %q", got)
		}
		set("a", ` { "n" : 1 } `, 0)
		set("b", "null", 0)
		if get("a") != `{"n":1}` || get("b") != "null" {
			t.Errorf("%q %q", get("a"), get("b"))
		}
		set("a", "2", time.Minute)
		if get("a") != "2" {
			t.Error("the new value is not there")
		}
		forward(time.Minute)
		if got := get("a"); got != "" {
			t.Errorf("its time is over: %q", got)
		}
		if there, err := v.Delete(ctx, "a"); there || err != nil {
			t.Errorf("%t, %v: it had ended", there, err)
		}
		if there, err := v.Delete(ctx, "b"); !there || err != nil {
			t.Errorf("%t, %v", there, err)
		}
		if there, err := v.Delete(ctx, "b"); there || err != nil {
			t.Errorf("%t, %v: a second time", there, err)
		}

		for _, k := range []string{"x/b", "x/B", "x/\u00e9", "x/%", "x/a", "y"} {
			set(k, "1", 0)
		}
		var all []string
		after := ""
		for range 10 {
			keys, next, err := v.List(ctx, "x/", after, 2)
			if err != nil {
				t.Fatal(err)
			}
			if all = append(all, keys...); next == "" {
				break
			}
			after = next
		}
		if want := []string{"x/%", "x/B", "x/a", "x/b", "x/\u00e9"}; !slices.Equal(all, want) {
			t.Errorf("%q, want %q", all, want)
		}
		if keys, next, err := v.List(ctx, "x/%", "", 0); err != nil || next != "" || len(keys) != 1 {
			t.Errorf("a sign for patterns in a prefix: %q, %v", keys, err)
		}
	})
}

func TestWhatCannotBeStored(t *testing.T) {
	both(t, Limits{10, 1 << 20}, func(t *testing.T, v Values, _ func(time.Duration)) {
		long := strings.Repeat("k", MaxKey+1)
		for name, c := range map[string]struct {
			key, value string
			ttl        time.Duration
			want       core.Kind
		}{
			"no key": {"", "1", 0, core.Invalid}, "a long key": {long, "1", 0, core.Invalid}, "a line in a key": {"a\nb", "1", 0, core.Invalid}, "bytes": {"a\xff", "1", 0, core.Invalid},
			"no value": {"a", "", 0, core.Invalid}, "no JSON": {"a", "{", 0, core.Invalid}, "two names": {"a", `{"a":1,"a":2}`, 0, core.Invalid},
			"a large value": {"a", `"` + strings.Repeat("x", MaxValue) + `"`, 0, core.TooLarge}, "much space": {"a", "1" + strings.Repeat(" ", 3*MaxValue), 0, core.TooLarge},
			"no time": {"a", "1", time.Millisecond, core.Invalid}, "a time in the past": {"a", "1", -time.Hour, core.Invalid}, "a long time": {"a", "1", MaxTTL + time.Hour, core.Invalid},
		} {
			if err := v.Set(t.Context(), c.key, value(c.value), c.ttl); !core.Is(err, c.want) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if err := v.Set(t.Context(), "a", value(`"`+strings.Repeat("x", MaxValue-2)+`"`), MaxTTL); err != nil {
			t.Errorf("the largest value: %v", err)
		}
		if err := v.Set(t.Context(), "a", value(strings.Repeat("[", 9000)+strings.Repeat("]", 9000)), 0); err != nil {
			t.Errorf("a deep value: %v", err)
		}
		for _, k := range []string{"", long, "a\x00"} {
			if _, err := v.Get(t.Context(), k); !core.Is(err, core.Invalid) {
				t.Errorf("get %q: %v", k, err)
			}
			if _, err := v.Delete(t.Context(), k); !core.Is(err, core.Invalid) {
				t.Errorf("delete %q: %v", k, err)
			}
		}
		for _, limit := range []int{-1, MaxList + 1} {
			if _, _, err := v.List(t.Context(), "", "", limit); !core.Is(err, core.Invalid) {
				t.Errorf("a list of %d: %v", limit, err)
			}
		}
		if _, _, err := v.List(t.Context(), "\x00", "", 1); !core.Is(err, core.Invalid) {
			t.Errorf("a prefix that is no text: %v", err)
		}
	})
}

// A tool cannot fill the database, also not with values that end at once.
func TestRoom(t *testing.T) {
	both(t, Limits{3, 100}, func(t *testing.T, v Values, forward func(time.Duration)) {
		ctx := t.Context()
		ok := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		full := func(err error) {
			t.Helper()
			if !core.Is(err, core.TooLarge) {
				t.Errorf("%v", err)
			}
		}
		ok(v.Set(ctx, "a", value("1"), time.Second))
		ok(v.Set(ctx, "b", value("1"), 0))
		ok(v.Set(ctx, "c", value("1"), 0))
		full(v.Set(ctx, "d", value("1"), 0))
		ok(v.Set(ctx, "c", value(`"`+strings.Repeat("x", 90)+`"`), 0))
		full(v.Set(ctx, "b", value(`"xxxxxxxxxx"`), 0))
		forward(time.Second)
		full(v.Set(ctx, "d", value(`"xxxxxx"`), 0))
		ok(v.Set(ctx, "d", value("1"), 0))
	})
}

// Nobody reads what another collection has stored, and each has its own room.
func TestCollectionsAreApart(t *testing.T) {
	s, d := database(t, Limits{1, 100})
	ctx := t.Context()
	if err := s.Of(ops).Set(ctx, "a", value("1"), 0); err != nil {
		t.Fatal(err)
	}
	other := s.Of(shop)
	if v, err := other.Get(ctx, "a"); v != nil || err != nil {
		t.Errorf("%s, %v", v, err)
	}
	if there, err := other.Delete(ctx, "a"); there || err != nil {
		t.Errorf("%t, %v", there, err)
	}
	if keys, _, err := other.List(ctx, "", "", 0); len(keys) > 0 || err != nil {
		t.Errorf("%q, %v", keys, err)
	}
	if err := other.Set(ctx, "a", value("2"), 0); err != nil {
		t.Error(err)
	}
	if v, err := s.Of(ops).Get(ctx, "a"); string(v) != "1" || err != nil {
		t.Errorf("%s, %v", v, err)
	}
	if err := s.Of(uuid.MustParse("00000000-0000-7000-8000-000000000009")).Set(ctx, "a", value("1"), 0); !core.Is(err, core.NotFound) {
		t.Errorf("a collection that is gone: %v", err)
	}

	if _, err := d.Pool.Exec(ctx, "UPDATE code.kv SET expires_at = now() WHERE collection_id = $1", shop); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Clean(ctx); n != 1 || err != nil {
		t.Errorf("%d cleaned, %v", n, err)
	}
	var left int
	if err := d.Pool.QueryRow(ctx, "SELECT count(*) FROM code.kv").Scan(&left); err != nil || left != 1 {
		t.Errorf("%d left, %v", left, err)
	}
}

// Many calls at once cannot take the last place twice.
func TestLastPlace(t *testing.T) {
	s, _ := database(t, Limits{5, 1000})
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := s.Of(ops).Set(t.Context(), fmt.Sprint(i), value("1"), 0); err != nil && !core.Is(err, core.TooLarge) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if keys, _, err := s.Of(ops).List(t.Context(), "", "", 0); len(keys) != 5 || err != nil {
		t.Errorf("%d keys, and 5 are the most: %v", len(keys), err)
	}
}

func TestTestRunsBeginWithValues(t *testing.T) {
	m, err := NewMemory(Limits{2, 100}, map[string]json.RawMessage{"a": value("[ 1 ]")})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := m.Get(context.Background(), "a"); !bytes.Equal(v, value("[1]")) || err != nil {
		t.Errorf("%s, %v", v, err)
	}
	if _, err := NewMemory(Limits{0, 100}, map[string]json.RawMessage{"a": value("1")}); err == nil {
		t.Error("more than there is room for")
	}
}
