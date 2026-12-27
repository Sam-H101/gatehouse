package main

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

// syncs asks again and again for a sync of a repository while something fails. In the end one that began after the last of these requests has to succeed: a sync that
// was broken off must leave nothing behind that stops the next one.
func syncs(ctx context.Context, ways []*rest, slug string, length, patience time.Duration, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, length+patience)
	defer cancel()
	type repository struct {
		Sync struct {
			State     string    `json:"state"`
			Reason    string    `json:"error"`
			Succeeded time.Time `json:"succeeded_at"`
		} `json:"sync"`
	}
	const nobody = "nobody says: "
	seen := map[string]int{}
	look := func(n int) (r repository) {
		if err := ways[n%len(ways)].ask(ctx, http.MethodGet, "/repositories/"+slug, nil, &r); err != nil {
			r.Sync.State = nobody + reasonOf(err)
		}
		seen[strings.TrimSuffix(r.Sync.State+": "+r.Sync.Reason, ": ")]++
		return r
	}
	request := func(n int) error {
		return ways[n%len(ways)].ask(ctx, http.MethodPost, "/repositories/"+slug+"/syncs", nil, nil)
	}
	pause := func() {
		select {
		case <-ctx.Done():
		case <-time.After(min(500*time.Millisecond, length/4)):
		}
	}
	begin := time.Now()
	n := 0
	for ; time.Since(begin) < length && ctx.Err() == nil; n++ {
		if err := request(n); err != nil {
			seen["not taken: "+reasonOf(err)]++
		}
		look(n)
		pause()
	}
	// The clock of the database decides what is later, so the time to be beaten comes from there too.
	first := look(n)
	for ; strings.HasPrefix(first.Sync.State, nobody) && ctx.Err() == nil; n++ {
		pause()
		first = look(n)
	}
	last := first.Sync.Succeeded
	var end error
	for asked := false; ; n++ {
		if !asked {
			asked = request(n) == nil
		}
		if r := look(n); asked && r.Sync.State == "ok" && r.Sync.Succeeded.After(last) {
			break
		} else if ctx.Err() != nil {
			end = fmt.Errorf("no sync has succeeded since %s: %s %s", last.UTC().Format("15:04:05"), r.Sync.State, r.Sync.Reason)
			break
		}
		pause()
	}
	for _, what := range slices.SortedFunc(maps.Keys(seen), func(a, b string) int { return cmp.Or(seen[b]-seen[a], strings.Compare(a, b)) }) {
		fmt.Fprintf(out, "%5d x %.220s\n", seen[what], what)
	}
	if end == nil {
		fmt.Fprintf(out, "the last sync succeeded %s after the last failure could happen\n", time.Since(begin.Add(length)).Round(time.Second))
	}
	return end
}
