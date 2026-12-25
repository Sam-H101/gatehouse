package testdb

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// What a process that has ended left behind goes away, and the databases of one that lives stay.
func TestSweep(t *testing.T) {
	db := New(t)
	ctx, admin := context.Background(), os.Getenv("GATEHOUSE_TEST_ADMIN_DB")
	left := "test_" + strings.ToLower(rand.Text())
	run(t, admin, fmt.Sprintf(`CREATE DATABASE %q`, left))
	run(t, admin, fmt.Sprintf(`CREATE DATABASE %q`, left+"_"+strings.ToLower(rand.Text())))
	runtime.GC() // the connection that says "this process lives" must survive it

	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	count := func(prefix string) (n int) {
		t.Helper()
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_database WHERE starts_with(datname, $1)`, prefix).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Another process may be sweeping at this moment. Then it is the one that drops them.
	for end := time.Now().Add(time.Minute); count(left) > 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the databases of a process that has ended are still there")
		}
		if err := sweep(ctx, conn); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(template); n != 2 {
		t.Errorf("%d databases of this process are left, want its template and that of this test", n)
	}
	if err := db.Pool.Ping(ctx); err != nil {
		t.Error(err)
	}
}
