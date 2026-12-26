package codestore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/codestore/db"
)

// Words makes what the search has of a version. It belongs into the statement that makes the version the current one, with WordsVersion.
func (m *Manifest) Words(code string) (vector string, cut bool) {
	return (&Searchable{Collection: m.Collection, Item: m.Item, Title: m.Title, Description: m.Description, Code: code}).Vector()
}

const reindexed = 20 // versions at a time

// Reindex is a job. It makes the words of current versions whose words are from an older rule, or missing. Until it is done, a search finds those by name
// and by piece only. Nothing is removed, so it returns 0.
func Reindex(pool *pgxpool.Pool) func(context.Context) (int64, error) {
	return func(ctx context.Context) (int64, error) {
		q := db.New(pool)
		for {
			rows, err := q.OldWords(ctx, db.OldWordsParams{Version: WordsVersion, MaxRows: reindexed})
			if err != nil {
				return 0, fmt.Errorf("versions with old words: %w", err)
			}
			for _, r := range rows {
				s := Searchable{Collection: r.Collection, Item: r.Item, Code: r.Code}
				if m, err := Read(r.Manifest); err == nil { // the signature does not matter here: nothing is shown that the search has not checked
					s.Title, s.Description = m.Title, m.Description
				}
				words, cut := s.Vector()
				if err := q.SetWords(ctx, db.SetWordsParams{ID: r.ID, Words: words, Cut: cut, Version: WordsVersion}); err != nil {
					return 0, fmt.Errorf("the words of %s: %w", Path(r.Collection, r.Item), err)
				}
			}
			if len(rows) < reindexed {
				return 0, nil
			}
		}
	}
}
