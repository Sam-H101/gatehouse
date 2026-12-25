package keys

import (
	"slices"
	"testing"

	"example.com/gatehouse/internal/testutil/testdb"
)

// A table that is not in the list would keep its old master key unnoticed, and lose its values when that key is taken away.
func TestEverySealedColumnIsKnown(t *testing.T) {
	db := testdb.New(t)
	rows, err := db.Pool.Query(t.Context(), `SELECT table_schema || '.' || table_name || '.' || column_name FROM information_schema.columns
		WHERE column_name LIKE '%sealed%' AND data_type = 'bytea' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got, want []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	for _, s := range sealedTables {
		want = append(want, s.name+"."+s.column)
	}
	slices.Sort(want)
	if rows.Err() != nil || !slices.Equal(got, want) {
		t.Errorf("the database has %v, and the job knows %v (%v)", got, want, rows.Err())
	}
}
