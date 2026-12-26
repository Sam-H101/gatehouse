package codestore

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/codestore/db"
	"example.com/gatehouse/internal/core"
)

// Query asks for current versions.
type Query struct {
	Text  string // words, a part of a name, or a piece of code
	Reach Reach  // what the caller may read
	Kinds []Kind // empty: all of them
	After string // Found.Next
	Limit int    // 0: 20. At most 50
}

// Hit is a version that a search found.
type Hit struct {
	Identity
	Title, Description string
	Lines              []Line // of the code, that match, at most five
	Partial            bool   // the index has only the first words of the code
	RevokedModules     []Load // that it loads, so it does not work
}

// Line is a line of code. Its text is cut to 300 characters around what was found.
type Line struct {
	Number int
	Text   string
}

// Found is one page of an answer, the best first.
type Found struct {
	Hits []Hit
	Next string // empty: there is no more
}

const (
	maxQuestion = 200 // characters
	usualHits   = 20
	maxHits     = 50
	maxLines    = 5
	maxLine     = 300 // characters

	// maxRanked is how many matches of one kind are compared. Whoever looks for a word that everything has gets the best of so many.
	maxRanked = 1000

	searchTime  = 3 * time.Second // in the database, for each statement
	searchQueue = 3 * time.Second // for a place
	maxQueue    = 20              // that wait, for each place
)

// Finder searches in stored code. The rights are part of each question to the database, so what the caller may not read is in no count, on no page and in
// no order. A few searches run at the same time, so that they never hold all the connections that the calls of tools need.
type Finder struct {
	pool    *pgxpool.Pool
	opener  *Opener
	places  chan struct{}
	waiting atomic.Int64
}

// NewFinder makes a Finder that uses up to a quarter of the connections.
func NewFinder(pool *pgxpool.Pool, opener *Opener) *Finder {
	return &Finder{pool: pool, opener: opener, places: make(chan struct{}, max(pool.Config().MaxConns/4, 1))}
}

func (f *Finder) enter(ctx context.Context) error {
	select {
	case f.places <- struct{}{}:
		return nil
	default:
	}
	defer f.waiting.Add(-1)
	if f.waiting.Add(1) <= int64(cap(f.places))*maxQueue {
		late := time.NewTimer(searchQueue)
		defer late.Stop()
		select {
		case f.places <- struct{}{}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-late.C:
		}
	}
	e := core.Errorf(core.Unavailable, "too many others search at the moment; try again in a few seconds")
	e.RetryAfter = 5 * time.Second
	return e
}

// arm is one way in which a version can match.
type arm int

const (
	byName  arm = iota // the slug has the text, the shortest first
	byWords            // the names, texts and code have all the words, by how often and where
	byPiece            // the code has the text just as it stands
)

// place is where a page ends: the last version on it, by arm, score and id.
type place struct {
	arm   int // in the order of the question
	score float64
	id    uuid.UUID
}

func (p place) String() string {
	b := binary.BigEndian.AppendUint64([]byte{byte(p.arm)}, math.Float64bits(p.score)) //nolint:gosec // G115: 0 to 2
	return base64.RawURLEncoding.EncodeToString(append(b, p.id[:]...))
}

var badPlace = invalid("after", "this is not the next page of a search; begin without it")

func readPlace(s string) (place, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 1+8+len(uuid.UUID{}) || b[0] > 2 {
		return place{}, badPlace
	}
	p := place{arm: int(b[0]), score: math.Float64frombits(binary.BigEndian.Uint64(b[1:]))}
	if math.IsNaN(p.score) || math.IsInf(p.score, 0) {
		return place{}, badPlace
	}
	copy(p.id[:], b[9:])
	return p, nil
}

// Search answers a question. The errors are for the caller.
func (f *Finder) Search(ctx context.Context, q Query) (*Found, error) {
	text := strings.TrimSpace(q.Text)
	switch n := utf8.RuneCountInString(text); {
	case n == 0:
		return nil, invalid("text", "say what to look for: words, a part of a name, or a piece of code")
	case !utf8.ValidString(text) || strings.ContainsRune(text, 0):
		return nil, invalid("text", "this is not plain text in UTF-8")
	case n > maxQuestion:
		return nil, invalid("text", "this has %d characters, and %d are the most", n, maxQuestion)
	}
	for _, k := range q.Kinds {
		if !slices.Contains(Kinds, k) {
			return nil, invalid("kinds", "there are tool, module, prompt and document")
		}
	}
	switch {
	case q.Limit == 0:
		q.Limit = usualHits
	case q.Limit < 0 || q.Limit > maxHits:
		return nil, invalid("limit", "%d are the most on a page", maxHits)
	}
	from := place{score: math.MaxFloat64}
	if q.After != "" {
		var err error
		if from, err = readPlace(q.After); err != nil {
			return nil, err
		}
	}
	a := ask(text)
	if a.words == nil && a.piece == "" {
		return nil, invalid("text", "this has no word, and a piece of code needs three characters or more")
	}
	if q.Reach.Empty() {
		return &Found{}, nil
	}
	if err := f.enter(ctx); err != nil {
		return nil, err
	}
	defer func() { <-f.places }()
	var found *Found
	err := pgx.BeginTxFunc(ctx, f.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		// A plan depends on the text and on the rights, so one that was made for another question is of no use. And the planner does not know that long
		// columns are stored apart and compressed, so it thinks too well of reading all of them.
		_, err := tx.Exec(ctx, "SELECT set_config('statement_timeout', $1, true), set_config('plan_cache_mode', 'force_custom_plan', true), "+
			"set_config('enable_seqscan', 'off', true)", strconv.FormatInt(searchTime.Milliseconds(), 10))
		if err != nil {
			return err
		}
		places, more, err := match(ctx, tx, &q, &a, from)
		if err != nil {
			return err
		}
		found = &Found{}
		if more {
			found.Next = places[len(places)-1].String()
		}
		found.Hits, err = f.hits(ctx, tx, places, &a)
		return err
	})
	if e, ok := errors.AsType[*pgconn.PgError](err); ok && e.Code == "57014" && ctx.Err() == nil { // query_canceled: the time is up
		return nil, core.Errorf(core.Timeout, "the search took too long; use a longer word or a longer piece of code, or search in one collection")
	}
	if err != nil {
		return nil, fmt.Errorf("search in stored code: %w", err)
	}
	return found, nil
}

// match finds a page of versions. Each arm leaves out what an arm before it has found, so nothing comes twice.
func match(ctx context.Context, tx pgx.Tx, q *Query, a *asked, from place) (out []place, more bool, err error) {
	arms := []arm{byName, byWords, byPiece}
	if a.exact {
		arms = []arm{byName, byPiece, byWords}
	}
	for i := from.arm; i < len(arms); i++ {
		if i > from.arm {
			from = place{arm: i, score: math.MaxFloat64}
		}
		sql, args := statement(q, a, arms[:i], arms[i], from, q.Limit+1-len(out))
		if sql == "" {
			continue
		}
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return nil, false, err
		}
		got, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (place, error) {
			p := place{arm: i}
			return p, row.Scan(&p.id, &p.score)
		})
		if err != nil {
			return nil, false, err
		}
		if out = append(out, got...); len(out) > q.Limit {
			return out[:q.Limit], true, nil
		}
	}
	return out, false, nil
}

// statement writes the question for one arm. Everything that a person has typed is a parameter. Empty: the arm has nothing to look for.
func statement(q *Query, a *asked, before []arm, now arm, from place, limit int) (string, []any) {
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	match := a.match(now, arg)
	if match == "" {
		return "", nil
	}
	match = "(" + match + ")"
	score := a.score(now, arg)
	if len(q.Kinds) > 0 {
		kinds := make([]string, len(q.Kinds))
		for i, k := range q.Kinds {
			kinds[i] = string(k)
		}
		match += " AND v.kind = ANY(" + arg(kinds) + ")"
	}
	for _, x := range before {
		if other := a.match(x, arg); other != "" {
			match += " AND NOT (" + other + ")"
		}
	}
	// Collections are asked one after the other, because the indexes can take one collection together with the words, and not a list of them: the code of
	// all others would be read and then left out, which takes time that tells something about it. Single items are read one by one. OFFSET 0 keeps the
	// planner from turning that around.
	end := " LIMIT " + strconv.Itoa(maxRanked)
	var parts []string
	if q.Reach.Everything {
		parts = append(parts, "(SELECT v.id, "+score+" AS score FROM code.versions v WHERE v.current AND "+match+end+")")
	} else {
		if len(q.Reach.Collections) > 0 {
			parts = append(parts, "(SELECT v.id, v.score FROM unnest("+arg(q.Reach.Collections)+"::uuid[]) AS shelf (id) CROSS JOIN LATERAL "+
				"(SELECT v.id, "+score+" AS score FROM code.versions v WHERE v.current AND v.collection_id = shelf.id AND "+match+" OFFSET 0) v"+end+")")
		}
		if len(q.Reach.Items) > 0 {
			parts = append(parts, "(SELECT v.id, "+score+" AS score FROM unnest("+arg(q.Reach.Items)+"::uuid[]) AS item (id) CROSS JOIN LATERAL "+
				"(SELECT * FROM code.versions o WHERE o.item_id = item.id AND o.current OFFSET 0) v WHERE "+match+end+")")
		}
	}
	last := arg(from.score) + "::float8"
	return "SELECT id, score FROM (" + strings.Join(parts, " UNION ALL ") + ") AS found WHERE score < " + last + " OR score = " + last + " AND id > " + arg(from.id) +
		" ORDER BY score DESC, id LIMIT " + strconv.Itoa(limit), args
}

// match is the condition of an arm. Empty: there is nothing to look for.
func (a *asked) match(x arm, arg func(any) string) string {
	switch {
	case x == byWords && a.text != "":
		return "v.words @@ " + arg(a.text) + "::text::tsquery"
	case x == byPiece && a.piece != "" && (a.exact || len(a.words) == 1): // of several words, the arm before it has found all that are whole
		return "v.code COLLATE \"C\" ILIKE " + arg(like(a.piece))
	case x != byName || a.name == "":
		return ""
	}
	var either []string
	if !strings.Contains(a.name, "/") {
		either = append(either, "v.name LIKE "+arg(like(a.name)))
	}
	if inside := a.inside(arg); inside != "" {
		either = append(either, inside)
	}
	return strings.Join(either, " OR ")
}

// inside finds a path such as ops/greet and the name of a tool such as ops_greet, also when the end is missing. No slug of a collection has one of
// those signs in it. Of a collection that does not exist, the condition has to be false and not null, because other arms ask for the opposite.
func (a *asked) inside(arg func(any) string) string {
	collection, item, ok := a.path()
	if !ok {
		return ""
	}
	return "v.collection_id = ANY(ARRAY(SELECT c.id FROM code.collections c WHERE c.slug = " + arg(collection) + ")) AND v.name LIKE " + arg(strings.TrimPrefix(like(item), "%"))
}

func (a *asked) path() (collection, item string, ok bool) {
	i := strings.IndexAny(a.name, "/_")
	if i < 0 || !ValidCollection(a.name[:i]) {
		return "", "", false
	}
	return a.name[:i], a.name[i+1:], true
}

// score says how good a match is, from 0 to 2 for names.
func (a *asked) score(x arm, arg func(any) string) string {
	switch x {
	case byWords:
		return "ts_rank('{0.1, 0.2, 0.4, 1}', v.words, " + arg(a.text) + "::text::tsquery, 1)::float8" // 1: a long text has every word more often
	case byPiece:
		return "0::float8"
	}
	name := arg(a.name) + "::text"
	score := "CASE WHEN v.name = " + name + " THEN 2 ELSE length(" + name + ")::float8 / length(v.name) END"
	if inside := a.inside(arg); inside != "" {
		_, item, _ := a.path()
		score = "CASE WHEN " + inside + " THEN 1 + length(" + arg(item) + "::text)::float8 / length(v.name) ELSE " + score + " END"
	}
	return score
}

// hits reads what was found, in the same order. A version that is not what was signed is left out.
func (f *Finder) hits(ctx context.Context, tx pgx.Tx, places []place, a *asked) ([]Hit, error) {
	if len(places) == 0 {
		return nil, nil
	}
	ids := make([]uuid.UUID, len(places))
	for i, p := range places {
		ids[i] = p.id
	}
	rows, err := db.New(tx).Versions(ctx, db.VersionsParams{Versions: ids})
	if err != nil {
		return nil, err
	}
	revoked, err := RevokedModules(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	found := make(map[uuid.UUID]*Hit, len(rows))
	opened := make(map[uuid.UUID]*Manifest, len(rows))
	signed := make(map[uuid.UUID]*Row, len(rows))
	for i := range rows {
		r := RowOf(&rows[i])
		m, err := f.opener.Open(ctx, r)
		if err != nil || !rows[i].Current { // told already, or it has changed since
			continue
		}
		opened[rows[i].ID], signed[rows[i].ID] = m, r
		found[rows[i].ID] = &Hit{Identity: r.Identity, Title: m.Title, Description: m.Description, Partial: rows[i].WordsCut, RevokedModules: revoked[rows[i].ID]}
	}
	// One after the other: fifty versions can have 12 MiB of code.
	codes, err := tx.Query(ctx, "SELECT id, code FROM code.versions WHERE id = ANY($1::uuid[])", ids)
	if err != nil {
		return nil, err
	}
	defer codes.Close()
	for codes.Next() {
		var id uuid.UUID
		var code string
		if err := codes.Scan(&id, &code); err != nil {
			return nil, err
		}
		m := opened[id]
		if m == nil {
			continue
		}
		if !m.Is(code) {
			_ = f.opener.Alarm(ctx, signed[id], ErrOtherCode)
			delete(found, id)
			continue
		}
		found[id].Lines = a.lines(code)
	}
	if err := codes.Err(); err != nil {
		return nil, err
	}
	out := make([]Hit, 0, len(found))
	for _, id := range ids {
		if h := found[id]; h != nil {
			out = append(out, *h)
		}
	}
	return out, nil
}

// ErrOtherCode is the cause of an alarm about a version whose code somebody has changed.
var ErrOtherCode = errors.New("the code is not the one of the manifest")

// Is reports whether the code of a version is the one that its manifest names.
func (m *Manifest) Is(code string) bool { return sum(code) == m.Source }

// RowOf is what Opener.Open takes.
func RowOf(r *db.VersionsRow) *Row {
	return &Row{
		Identity: Identity{r.Collection, r.Item, Kind(r.Kind), int(r.Number)}, Manifest: r.Manifest, ContentHash: r.ContentHash, Signature: r.Signature, SigningKey: r.SigningKey,
	}
}

// lines picks the lines that match best, in the order of the code.
func (a *asked) lines(code string) []Line {
	type candidate struct {
		Line
		score int
	}
	var best []candidate
	piece := strings.ToLower(a.piece)
	number := 0
	for line := range strings.Lines(code) {
		number++
		line = strings.TrimRight(line, "\r\n")
		score, at := 0, 0
		if piece != "" {
			if i := strings.Index(strings.ToLower(line), piece); i >= 0 {
				score, at = maxAsked+1, i
			}
		}
		if score == 0 {
			score, at = a.count(line)
		}
		if score == 0 {
			continue
		}
		// Of lines with the same score the first ones stay.
		i := len(best)
		for i > 0 && best[i-1].score < score {
			i--
		}
		if i < maxLines {
			best = slices.Insert(best, i, candidate{Line{number, around(line, at)}, score})
			best = best[:min(len(best), maxLines)]
		}
		if len(best) == maxLines && best[maxLines-1].score > maxAsked {
			break // no line can be better
		}
	}
	if a.exact && len(best) > 0 && best[0].score > maxAsked { // then lines with some of its words are not what was asked for
		best = slices.DeleteFunc(best, func(c candidate) bool { return c.score <= maxAsked })
	}
	slices.SortFunc(best, func(a, b candidate) int { return a.Number - b.Number })
	out := make([]Line, len(best))
	for i, b := range best {
		out[i] = b.Line
	}
	return out
}

// count says how many of the words are in a line, and where the first one is.
func (a *asked) count(line string) (n, at int) {
	var has [maxAsked]bool
	words(line, func(from int, word string) bool {
		parts := split(word)
		for i := range parts {
			one, rest := joined(parts[i:i+1]), joined(parts[i:])
			for j, w := range a.words {
				if has[j] || !w.fits(one) && !w.fits(rest) {
					continue
				}
				if n == 0 {
					at = from
				}
				has[j] = true
				n++
			}
		}
		return n < len(a.words)
	})
	return n, at
}

// around cuts a long line so that what stands at the byte at is in it.
func around(line string, at int) string {
	if utf8.RuneCountInString(line) <= maxLine {
		return strings.ToValidUTF8(line, "\uFFFD")
	}
	at = min(at, len(line)) // small letters can take more bytes
	from := 0
	if utf8.RuneCountInString(line[:at]) > maxLine/2 {
		for from = at; from > 0 && utf8.RuneCountInString(line[from:at]) < maxLine/4; {
			_, size := utf8.DecodeLastRuneInString(line[:from])
			from -= size
		}
	}
	n := 0
	for i := range line[from:] {
		if n == maxLine {
			return strings.ToValidUTF8(line[from:from+i], "\uFFFD")
		}
		n++
	}
	return strings.ToValidUTF8(line[from:], "\uFFFD")
}
