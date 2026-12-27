package main

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestLinks(t *testing.T) {
	page := `<a href="/people?page=2&amp;q=x">next</a> <a class="x" href="/roles/1">role</a> <a href="/static/app.css">style</a>
		<a href="//evil.example.com/">other host</a> <a href="https://example.com/">outside</a> <a href="/auth/logout">out</a>
		<a href="/audit/export?format=csv">all of it</a> <a href="#top">top</a>`
	if got, want := links([]byte(page)), []string{"/people?page=2&q=x", "/roles/1"}; !slices.Equal(got, want) {
		t.Errorf("links %q, want %q", got, want)
	}
}

func TestKind(t *testing.T) {
	for _, same := range [][2]string{
		{"/people/1", "/people/2"},
		{"/collections/a/items/b", "/collections/c/items/d"},
		{"/audit?tool=a&user=1", "/audit?user=2&tool=b"},
	} {
		if kind(same[0]) != kind(same[1]) {
			t.Errorf("%s and %s are two kinds", same[0], same[1])
		}
	}
	for _, two := range [][2]string{
		{"/people", "/people/1"},
		{"/people/1", "/people/1/apps"},
		{"/people", "/people?page=2"},
		{"/new/agent", "/new/role"},
		{"/account/tokens", "/account/apps"},
	} {
		if kind(two[0]) == kind(two[1]) {
			t.Errorf("%s and %s are one kind", two[0], two[1])
		}
	}
}

func TestLook(t *testing.T) {
	site := map[string]string{
		"/":         `<a href="/people">People</a> <a href="/roles">Roles</a>`,
		"/people":   `<a href="/">Home</a> <a href="/people/1">Ann</a> <a href="/people/2">Bea</a>`,
		"/people/1": `<a href="/people/2">Bea</a> <a href="/people">People</a>`,
		"/roles":    ``,
	}
	synctest.Test(t, func(t *testing.T) {
		calls, busy := map[string]int{}, 2
		get := func(path string) (int, []byte, time.Duration, error) {
			if path == "/roles" && busy > 0 {
				busy--
				return http.StatusTooManyRequests, nil, time.Hour, nil
			}
			calls[path]++
			return http.StatusOK, []byte(site[path]), time.Duration(calls[path]) * time.Millisecond, nil
		}
		start := time.Now()
		list, err := look(t.Context(), get, []string{"/"}, 5, 100)
		if err != nil {
			t.Fatal(err)
		}
		var paths []string
		for _, m := range list {
			paths = append(paths, m.path)
			// What was refused is not a measurement.
			if calls[m.path] != 5 || m.p50 != 3*time.Millisecond || m.most != 5*time.Millisecond || m.status != http.StatusOK || m.bytes != len(site[m.path]) {
				t.Errorf("%+v after %d calls", m, calls[m.path])
			}
		}
		if got := strings.Join(paths, " "); got != "/ /people /roles /people/1" {
			t.Errorf("looked at %s", got)
		}
		if waited := time.Since(start); waited != 2*time.Second {
			t.Errorf("waited %s for a refusal", waited)
		}
		if list, err = look(t.Context(), get, []string{"/"}, 1, 2); err != nil || len(list) != 2 {
			t.Errorf("%d pages, %v; two were allowed", len(list), err)
		}
	})
	gone := errors.New("gone")
	if _, err := look(t.Context(), func(string) (int, []byte, time.Duration, error) { return 0, nil, 0, gone }, []string{"/"}, 1, 1); !errors.Is(err, gone) {
		t.Errorf("error %v", err)
	}
}
