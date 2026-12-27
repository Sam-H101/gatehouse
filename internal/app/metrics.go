package app

import (
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/tlsid"
)

// figures reads numbers that other packages keep, at the moment when somebody asks for the metrics.
type figures struct {
	policy   func() snapshot.Stats
	pool     func() *pgxpool.Stat
	streams  func() int
	replicas func() int
	clock    func() time.Duration
	public   func() time.Time // when the certificate of the public address ends; zero: something in front has it
}

type figure struct {
	desc *prometheus.Desc
	kind prometheus.ValueType
}

func gauge(name, help string, labels ...string) figure {
	return figure{desc: prometheus.NewDesc(name, help, labels, nil), kind: prometheus.GaugeValue}
}

func counter(name, help string, labels ...string) figure {
	return figure{desc: prometheus.NewDesc(name, help, labels, nil), kind: prometheus.CounterValue}
}

func (f figure) of(v float64, labels ...string) prometheus.Metric {
	return prometheus.MustNewConstMetric(f.desc, f.kind, v, labels...)
}

var (
	policyVersion   = gauge("gatehouse_policy_version", "Version of the policy that this replica uses. Replicas with different numbers for more than a moment are a problem.")
	policyAge       = gauge("gatehouse_policy_age_seconds", "Time since this replica last checked for changes. Above database.max_stale it refuses calls.")
	policyListening = gauge("gatehouse_policy_listening", "Whether changes arrive at once (1) or only with the next check (0).")
	policyChecks    = counter("gatehouse_policy_checks_total", "Checks for changes.", "result")
	policyLoads     = counter("gatehouse_policy_loads_total", "Times that data was read again because it changed.", "what")
	liveTokens      = gauge("gatehouse_api_tokens", "API tokens that are valid now.")
	revokedGrants   = gauge("gatehouse_revoked_grants", "Revoked OAuth grants whose access tokens may not have expired yet.")
	poolConns       = gauge("gatehouse_database_connections", "Connections of the pool.", "state")
	poolMax         = gauge("gatehouse_database_max_connections", "Size of the pool.")
	poolWaits       = counter("gatehouse_database_waits_total", "Times that a query had to wait for a free connection.")
	poolWaitTime    = counter("gatehouse_database_wait_seconds_total", "Time that queries waited for a connection.")
	mcpStreams      = gauge("gatehouse_mcp_streams", "Open streams for change notices.")
	replicasAlive   = gauge("gatehouse_replicas", "Replicas of the gateway that this one knows to be alive.")
	clockBehind     = gauge("gatehouse_clock_behind_seconds", "How far the clock of this machine is behind the one of the database. Negative: ahead. Beyond a minute replicas refuse each other's access tokens.")
	publicEnds      = gauge("gatehouse_public_certificate_expires_timestamp_seconds", "When the certificate of the public address ends. Missing: http.tls_cert is not set, so something in front of the gateway has the certificate.")
)

func (f figures) Describe(ch chan<- *prometheus.Desc) {
	for _, x := range []figure{
		policyVersion, policyAge, policyListening, policyChecks, policyLoads, liveTokens, revokedGrants,
		poolConns, poolMax, poolWaits, poolWaitTime, mcpStreams, replicasAlive, clockBehind, publicEnds,
	} {
		ch <- x.desc
	}
}

func (f figures) Collect(ch chan<- prometheus.Metric) {
	s := f.policy()
	listening := 0.0
	if s.Listening {
		listening = 1
	}
	ch <- policyVersion.of(float64(s.Version))
	ch <- policyAge.of(s.Age.Seconds())
	ch <- policyListening.of(listening)
	ch <- policyChecks.of(float64(max(s.Checks-s.Failures, 0)), "ok")
	ch <- policyChecks.of(float64(s.Failures), "failed")
	ch <- policyLoads.of(float64(s.Loads), "policy")
	ch <- policyLoads.of(float64(s.CredentialLoads), "credentials")
	ch <- liveTokens.of(float64(s.Tokens))
	ch <- revokedGrants.of(float64(s.RevokedGrants))
	p := f.pool()
	ch <- poolConns.of(float64(p.AcquiredConns()), "used")
	ch <- poolConns.of(float64(p.IdleConns()), "idle")
	ch <- poolMax.of(float64(p.MaxConns()))
	ch <- poolWaits.of(float64(p.EmptyAcquireCount()))
	ch <- poolWaitTime.of(p.EmptyAcquireWaitTime().Seconds())
	ch <- mcpStreams.of(float64(f.streams()))
	ch <- replicasAlive.of(float64(f.replicas()))
	ch <- clockBehind.of(f.clock().Seconds())
	if at := f.public(); !at.IsZero() {
		ch <- publicEnds.of(float64(at.Unix()))
	}
}

// answers counts what the public address answered. The routes of an area have one line together, or every scanner of addresses would make new ones.
func answers(reg prometheus.Registerer, mcp string) func(route string, status int) {
	counted := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gatehouse_http_requests_total",
		Help: "Requests to the public address by area (mcp, oauth, api, web) and class of the status. The class none is a connection that ended before an answer.",
	}, []string{"area", "status"})
	reg.MustRegister(counted)
	for _, area := range []string{"mcp", "oauth", "api", "web"} {
		for _, class := range []string{"2xx", "5xx"} { // so that the first error is an increase
			counted.WithLabelValues(area, class)
		}
	}
	return func(route string, status int) {
		_, path, _ := strings.Cut(route, " ")
		if path == "" {
			path = route
		}
		area, class := "web", "none"
		switch {
		case path == mcp:
			area = "mcp"
		case strings.HasPrefix(path, "/api/"):
			area = "api"
		case strings.HasPrefix(path, "/oauth/"), strings.HasPrefix(path, "/.well-known/"):
			area = "oauth"
		}
		if status >= 100 && status < 600 {
			class = strconv.Itoa(status/100) + "xx"
		}
		counted.WithLabelValues(area, class).Inc()
	}
}

// certificateMetrics shows when the internal certificates end. `gatehouse certs` renews them, if somebody runs it.
func certificateMetrics(reg prometheus.Registerer, files map[string]*tlsid.Files) {
	for role, f := range files {
		reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "gatehouse_certificate_expires_timestamp_seconds", Help: "When the internal certificate of a role of this process ends.",
			ConstLabels: prometheus.Labels{"role": role},
		}, func() float64 { return float64(f.NotAfter().UnixMilli()) / float64(time.Second/time.Millisecond) }))
	}
}
