package guides

import (
	"maps"
	"net/url"
	"slices"
	"strings"

	"example.com/gatehouse/test/browser"
)

// named are the parts of an address behind which the name or the number of something stands.
var named = []string{
	"agents", "audit", "bindings", "clients", "code", "connectors", "event", "groups", "import", "imports", "item", "items", "operation", "operations", "people",
	"projects", "repositories", "roles", "sessions", "test", "tests", "tokens", "versions", "workspaces",
}

// shape is an address without the names of things in it, so that the pages of two workspaces are one page.
func shape(u *url.URL) string {
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	for i := 1; i < len(parts); i++ {
		if slices.Contains(named, parts[i-1]) && u.Path != "/clients/requests" && !strings.HasPrefix(u.Path, "/audit/export") {
			parts[i] = "*"
		}
	}
	if len(parts) == 4 && parts[1] == "test" { // /new/test/{collection}/{item}
		parts[3] = "*"
	}
	var names []string
	for name := range u.Query() {
		names = append(names, name)
	}
	slices.Sort(names)
	out := "/" + strings.Join(parts, "/")
	if names != nil {
		out += "?" + strings.Join(names, "&")
	}
	return out
}

// walk opens every page that a link leads to, one of each shape, in an installation in which something has happened. Every page has to answer and to have no
// fault that axe-core finds; what a script or a request does wrong meanwhile fails the test at its end. Those whose addresses begin with family also have
// to work with the keyboard alone. The others are left out unless rest is set. want are shapes that it has to find.
func (g *guide) walk(family []string, rest bool, want ...string) {
	g.t.Helper()
	tab := g.alice.Beside()
	inside := func(path string) bool {
		return slices.ContainsFunc(family, func(p string) bool { return strings.HasPrefix(path, p) })
	}
	seen := map[string]bool{}
	next := []string{"/"}
	for len(next) > 0 {
		at := next[0]
		next = next[1:]
		tab.Open(at)
		tab.Check(at)
		if inside(at) {
			tab.Walk()
		}
		for _, link := range browser.Get[[]string](tab, `[...document.querySelectorAll("a[href]")].filter((a) => a.origin === location.origin && !a.hasAttribute("download")).map((a) => a.href)`) {
			u, err := url.Parse(link)
			if err != nil {
				g.t.Errorf("%s leads to %q: %v", at, link, err)
				continue
			}
			s := shape(u)
			if !inside(u.Path) { // a filter or the next page of a list
				s, _, _ = strings.Cut(s, "?")
			}
			// A download is no page, and signing in again leaves the site.
			if seen[s] || s == "/" || strings.HasSuffix(u.Path, "/download") || strings.HasPrefix(u.Path, "/auth/") || !rest && !inside(u.Path) {
				continue
			}
			seen[s] = true
			next = append(next, u.RequestURI())
		}
	}
	for _, s := range want {
		if !seen[s] {
			g.t.Errorf("no link leads to %s", s)
		}
	}
	g.t.Logf("%d pages: %s", len(seen), strings.Join(slices.Sorted(maps.Keys(seen)), " "))
}
