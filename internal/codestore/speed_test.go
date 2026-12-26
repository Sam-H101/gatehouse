package codestore_test

import (
	"cmp"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/executor/manifest"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/testutil/codetest"
	"example.com/gatehouse/internal/testutil/testdb"
)

const (
	speedItems       = 10_000
	speedCollections = 100
	speedCallers     = 50
	speedConnections = 40 // a quarter of them is for searches
)

// program writes code that looks like that of people: a few names are everywhere and most are rare, and lines are indented.
func program(r *rand.Rand, names []string) string {
	common := rand.NewZipf(r, 1.1, 4, uint64(len(names)-1))
	name := func() string { return names[common.Uint64()] }
	var b strings.Builder
	b.WriteString("def main(input):\n")
	for lines := int(20 * (1 + r.ExpFloat64()*4)); lines > 0 && b.Len() < codestore.MaxSource-500; lines-- {
		b.WriteString(strings.Repeat("    ", 1+r.IntN(3)))
		switch r.IntN(4) {
		case 0:
			fmt.Fprintf(&b, "%s = %s(%s, %s=%d)\n", name(), name(), name(), name(), r.IntN(1000))
		case 1:
			fmt.Fprintf(&b, "if %s.%s == \"%s\":\n", name(), name(), name())
		case 2:
			fmt.Fprintf(&b, "# %s %s of the %s %s\n", name(), name(), name(), name())
		case 3:
			fmt.Fprintf(&b, "return {\"%s\": %s[\"%s\"], \"%s\": None}\n", name(), name(), name(), name())
		}
	}
	return b.String()
}

func speedNames(r *rand.Rand) []string {
	syllables := strings.Fields("get set load user file page token parse http re quest sys tem log ser ver time out list item key value path node tree in dex count name re port mail in voice or der cus tomer date text line block hash sum de ploy ro le act ion")
	out := make([]string, 20_000)
	for i := range out {
		parts := make([]string, 1+r.IntN(4))
		for j := range parts {
			parts[j] = syllables[r.IntN(len(syllables))]
		}
		if r.IntN(3) == 0 {
			for j := 1; j < len(parts); j++ {
				parts[j] = strings.ToUpper(parts[j][:1]) + parts[j][1:]
			}
			out[i] = strings.Join(parts, "")
		} else {
			out[i] = strings.Join(parts, "_")
		}
		if i > 500 && r.IntN(2) == 0 {
			out[i] += fmt.Sprint(r.IntN(1000))
		}
	}
	return out
}

// BenchmarkSearch has 10,000 items and 50 callers who ask without a pause:
//
//	go test ./internal/codestore -run XXX -bench BenchmarkSearch -benchtime 2000x
func BenchmarkSearch(b *testing.B) {
	d := testdb.New(b)
	store := codetest.New(b, d)
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: the same code each time
	names := speedNames(r)
	_, signer, err := store.Signer(keys.ManifestSigning)
	if err != nil {
		b.Fatal(err)
	}
	admin, err := pgx.Connect(b.Context(), d.Admin)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = admin.Close(b.Context()) }()
	exec := func(q string, args ...any) {
		b.Helper()
		if _, err := admin.Exec(b.Context(), q, args...); err != nil {
			b.Fatal(err)
		}
	}
	exec("SET session_replication_role = replica") // all of it at once, without a step for each
	collections, items := make([]uuid.UUID, speedCollections), make([]uuid.UUID, speedItems)
	for i := range collections {
		collections[i] = uuid.NewV7()
		exec("INSERT INTO code.collections (id, project_id, slug, name) VALUES ($1, $2, $3, $3)", collections[i], store.Project, fmt.Sprintf("team%d", i))
	}
	size := 0
	for i := range items {
		items[i] = uuid.NewV7()
	}
	slug := func(i int) string { return fmt.Sprintf("%s_%d", strings.ToLower(names[i*2]), i) }
	if _, err := admin.CopyFrom(b.Context(), pgx.Identifier{"code", "items"}, []string{"id", "collection_id", "slug", "kind"}, pgx.CopyFromSlice(len(items), func(i int) ([]any, error) {
		return []any{items[i], collections[i%speedCollections], slug(i), "tool"}, nil
	})); err != nil {
		b.Fatal(err)
	}
	if _, err := admin.CopyFrom(b.Context(), pgx.Identifier{"code", "versions"}, []string{"id", "item_id", "collection_id", "number", "status", "current", "name", "code", "manifest", "content_hash", "signature", "signing_key"}, pgx.CopyFromSlice(len(items), func(i int) ([]any, error) {
		code := program(r, names)
		if i%speedCollections >= 50 && i%2 == 0 { // in a quarter of all items, and only in collections that the callers with few rights do not see
			code += "onlyhidden = 1\n"
		}
		size += len(code)
		built, err := codestore.Build(codestore.Identity{Collection: fmt.Sprintf("team%d", i%speedCollections), Item: slug(i), Kind: codestore.Tool, Number: 1},
			codestore.Spec{Title: names[r.IntN(500)], Description: "Does " + names[r.IntN(500)] + " with " + names[r.IntN(5000)] + ".", Input: noInput}, code, nil)
		if err != nil {
			return nil, err
		}
		signature, err := manifest.Sign(signer, built.Raw)
		return []any{uuid.NewV7(), items[i], collections[i%speedCollections], 1, "published", true, slug(i), code, string(built.Raw), built.Hash[:], signature, codetest.KeyID}, err
	})); err != nil {
		b.Fatal(err)
	}
	begun := time.Now()
	if _, err := codestore.Reindex(d.Pool)(b.Context()); err != nil {
		b.Fatal(err)
	}
	b.Logf("%d items with %d MiB of code, words made in %s", len(items), size>>20, time.Since(begun).Round(time.Millisecond))
	exec("VACUUM ANALYZE code.versions")
	var table, index string
	if err := admin.QueryRow(b.Context(), "SELECT pg_size_pretty(pg_table_size('code.versions')), pg_size_pretty(pg_indexes_size('code.versions'))").Scan(&table, &index); err != nil {
		b.Fatal(err)
	}
	b.Logf("the table has %s and its indexes %s", table, index)

	config, err := pgxpool.ParseConfig(d.App)
	if err != nil {
		b.Fatal(err)
	}
	config.MaxConns = speedConnections
	pool, err := pgxpool.NewWithConfig(b.Context(), config)
	if err != nil {
		b.Fatal(err)
	}
	defer pool.Close()
	finder := codestore.NewFinder(pool, codestore.NewOpener(store, slog.New(slog.DiscardHandler), nil))
	some := codestore.Reach{Collections: collections[:5]}
	for i := range 300 {
		some.Items = append(some.Items, items[i*31+7])
	}
	piece := "" // from the middle of a program that is there
	if err := pool.QueryRow(b.Context(), "SELECT substr(code, 400, 25) FROM code.versions WHERE collection_id = $1 LIMIT 1", collections[1]).Scan(&piece); err != nil {
		b.Fatal(err)
	}
	for _, reach := range []struct {
		name string
		codestore.Reach
	}{{"everything", everything}, {"5_collections", codestore.Reach{Collections: collections[:5]}}, {"5_collections_and_items", some}} {
		for _, q := range []struct{ name, text string }{
			{"common_word", "input"},
			{"two_words", "load user"},
			{"rare_name", slug(777)},
			{"rare_piece", strings.TrimSpace(piece)},
			{"common_piece", "(input):"},
			{"one_letter", "a"},
			{"only_hidden", "onlyhidden"},
			{"only_hidden_piece", "onlyhidden = 1"},
			{"nowhere", "onlyhiddex"},
			{"nowhere_piece", "onlyhiddex = 1"},
		} {
			b.Run(reach.name+"/"+q.name, func(b *testing.B) {
				var mu sync.Mutex
				var took []time.Duration
				refused, hits := 0, 0
				b.SetParallelism(max(speedCallers/runtime.GOMAXPROCS(0), 1))
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						begun := time.Now()
						found, err := finder.Search(b.Context(), codestore.Query{Text: q.text, Reach: reach.Reach})
						mu.Lock()
						if err != nil {
							refused++
						} else {
							took, hits = append(took, time.Since(begun)), len(found.Hits)
						}
						mu.Unlock()
					}
				})
				slices.SortFunc(took, func(a, b time.Duration) int { return cmp.Compare(a, b) })
				if len(took) == 0 {
					b.Fatal("every search failed")
				}
				at := func(share float64) float64 {
					return float64(took[int(float64(len(took)-1)*share)].Microseconds()) / 1000
				}
				b.ReportMetric(at(0.5), "p50-ms")
				b.ReportMetric(at(0.95), "p95-ms")
				b.ReportMetric(at(0.99), "p99-ms")
				b.ReportMetric(float64(refused), "failed")
				b.ReportMetric(float64(hits), "hits")
			})
		}
	}
}
