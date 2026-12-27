package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tlsid"
)

// The objective for the availability is computed from these lines, so a wrong area hides an outage, and an area that a caller can make up fills Prometheus.
func TestAnswersAreCountedByArea(t *testing.T) {
	reg := prometheus.NewPedanticRegistry()
	count := answers(reg, "/mcp")
	for _, x := range []struct {
		route  string
		status int
	}{
		{"POST /mcp", 200},
		{"GET /mcp", 503},
		{"/mcp", 0},
		{"POST /mcp/x", 404},
		{"GET /api/v1/agents/{id}", 403},
		{"POST /oauth/token", 400},
		{"GET /.well-known/oauth-authorization-server", 200},
		{"", 404},
		{"/", 404},
		{"GET /audit", 302},
		{"GET /", 999},
	} {
		count(x.route, x.status)
	}
	err := testutil.GatherAndCompare(reg, strings.NewReader(`
# HELP gatehouse_http_requests_total Requests to the public address by area (mcp, oauth, api, web) and class of the status. The class none is a connection that ended before an answer.
# TYPE gatehouse_http_requests_total counter
gatehouse_http_requests_total{area="api",status="2xx"} 0
gatehouse_http_requests_total{area="api",status="4xx"} 1
gatehouse_http_requests_total{area="api",status="5xx"} 0
gatehouse_http_requests_total{area="mcp",status="2xx"} 1
gatehouse_http_requests_total{area="mcp",status="5xx"} 1
gatehouse_http_requests_total{area="mcp",status="none"} 1
gatehouse_http_requests_total{area="oauth",status="2xx"} 1
gatehouse_http_requests_total{area="oauth",status="4xx"} 1
gatehouse_http_requests_total{area="oauth",status="5xx"} 0
gatehouse_http_requests_total{area="web",status="2xx"} 0
gatehouse_http_requests_total{area="web",status="3xx"} 1
gatehouse_http_requests_total{area="web",status="4xx"} 3
gatehouse_http_requests_total{area="web",status="5xx"} 0
gatehouse_http_requests_total{area="web",status="none"} 1
`))
	if err != nil {
		t.Error(err)
	}
}

// Alerts ask for these, and each comes from another package. A gateway that is not in order has to show it.
func TestFiguresOfAGatewayInTrouble(t *testing.T) {
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{"gateway"}, ServerNames: []string{"gatehouse.example.com"}, Valid: 48 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	c := gatewayConfig(t, testdb.New(t).App, "")
	c.Database.MaxConns = 4
	c.HTTP.TLSCert, c.HTTP.TLSKey = filepath.Join(dir, "server", "tls.crt"), filepath.Join(dir, "server", "tls.key")
	a, err := New(t.Context(), Options{Config: c, Version: "1", Log: quiet}) // it does not run yet, so nothing changes the figures but this test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	a.gate.replicas.clock.Store(int64(-7 * time.Second))

	var held []*pgxpool.Conn
	for range c.Database.MaxConns {
		one, err := a.gate.pool.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, one)
	}
	waited := make(chan error, 1)
	go func() { waited <- a.gate.pool.Ping(t.Context()) }()
	const patience = 50 * time.Millisecond
	time.Sleep(patience) // the last connection stays busy for at least so long. How much longer does not matter
	for _, one := range held {
		one.Release()
	}
	if err := <-waited; err != nil {
		t.Fatal(err)
	}

	now := map[string]float64{}
	families, err := a.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			now[f.GetName()] += m.GetGauge().GetValue() + m.GetCounter().GetValue()
		}
	}
	if v := now["gatehouse_clock_behind_seconds"]; v != -7 {
		t.Errorf("the clock is 7 seconds ahead, and the metric says %v", v)
	}
	if left := time.Until(time.Unix(int64(now["gatehouse_public_certificate_expires_timestamp_seconds"]), 0)); left < 47*time.Hour || left > 48*time.Hour {
		t.Errorf("the public certificate is good for 48 hours, and the metric says %v", left)
	}
	if v := now["gatehouse_database_wait_seconds_total"]; v <= 0 || now["gatehouse_database_waits_total"] < 1 {
		t.Errorf("a query waited for a connection, and the metric says %v seconds", v)
	}
	if v := now["gatehouse_database_max_connections"]; v != 4 {
		t.Errorf("%v connections at most", v)
	}
}

func TestRoomOnTheVolume(t *testing.T) {
	dir := t.TempDir()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(volume(dir))
	read := func() map[string]float64 {
		t.Helper()
		families, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for _, f := range families {
			out[f.GetName()] = f.GetMetric()[0].GetGauge().GetValue()
		}
		return out
	}
	now := read()
	if size, free := now["gatehouse_datanode_size_bytes"], now["gatehouse_datanode_free_bytes"]; size < 1<<20 || free <= 0 || free > size {
		t.Errorf("%v bytes of %v are free", free, size)
	}
	if most, free := now["gatehouse_datanode_max_files"], now["gatehouse_datanode_free_files"]; free > most {
		t.Errorf("%v files of %v are free", free, most)
	}
	reg2 := prometheus.NewPedanticRegistry()
	gone := filepath.Join(dir, "gone")
	reg2.MustRegister(volume(gone))
	if n, err := testutil.GatherAndCount(reg2); err != nil || n != 0 {
		t.Errorf("a volume that is gone has %d figures, %v", n, err)
	}
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	if n, _ := testutil.GatherAndCount(reg2); n < 2 {
		t.Errorf("%d figures after the volume came back", n)
	}
}
