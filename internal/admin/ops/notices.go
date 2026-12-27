package ops

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/keys"
)

const (
	replicaStale = 15 * time.Second // three missed signs of life, as in internal/app
	daysLow      = 3                // the audit keeper makes seven days in advance and tries again every hour
	openDays     = 2                // yesterday can be open until the daily run of the retention command
	streamLate   = 5 * time.Minute
	figuresLate  = 5 * time.Minute
	rotationLate = 24 * time.Hour
	namedAtMost  = 5 // days, roles and names in one notice
)

// health is what the notices are made of. It is apart from where it comes from, so that a test can make every case.
type health struct {
	now  time.Time
	asOf time.Time

	state         *audit.State
	stateErr      error
	checkpoint    time.Duration // audit.checkpoint
	streaming     bool
	behind        time.Duration
	behindErr     error
	logsAnchors   bool // the process log has the level info, so it names every checkpoint
	broken        []authz.RoleError
	keys          []keys.Info
	rotation      time.Duration // oauth.key_rotation; 0: never
	peers         []Peer
	replicas      []admin.Replica
	valkey        bool
	verifiedStore bool     // the connection to the database checks whom it talks to
	doubt         string   // commits of the database are lost, and nobody has looked into it
	leftOut       []string // people and the groups that they were not put into
}

func (s *Service) notices(ctx context.Context, o *overview) []admin.Notice {
	c := s.o.Config
	h := health{
		now: o.now, asOf: o.asOf, checkpoint: c.Audit.Checkpoint, streaming: s.o.Stream != nil, logsAnchors: c.LogLevel == "info" || c.LogLevel == "debug",
		keys: s.o.Keys.List(), rotation: c.OAuth.KeyRotation, replicas: o.replicas, valkey: len(c.Valkey.Addresses) > 0, verifiedStore: s.verifiedStore(),
		leftOut: o.leftOut,
	}
	if s.o.Doubt != nil {
		h.doubt = s.o.Doubt()
	}
	h.state, h.stateErr = s.inspector.State(ctx)
	if h.streaming {
		h.behind, h.behindErr = s.o.Stream.Behind(ctx)
	}
	if h.stateErr != nil || h.behindErr != nil {
		s.log().WarnContext(ctx, "the state of the audit log is not known", "error", h.stateErr, "stream", h.behindErr)
	}
	if snap, err := s.guard.Snapshots.Get(); err == nil {
		if p, ok := snap.Policy.(interface{ Broken() []authz.RoleError }); ok {
			h.broken = p.Broken()
		}
	}
	if s.o.Peers != nil {
		h.peers = s.o.Peers()
	}
	return h.notices()
}

// verifiedStore follows the warning at the start of a gateway.
func (s *Service) verifiedStore() bool {
	c := s.guard.Pool.Config().ConnConfig
	a, err := netip.ParseAddr(c.Host)
	local := c.Host == "localhost" || strings.HasPrefix(c.Host, "/") || err == nil && a.IsLoopback()
	return local || c.TLSConfig != nil && !c.TLSConfig.InsecureSkipVerify
}

// notices returns what somebody should look at, the errors first.
func (h *health) notices() []admin.Notice {
	var out []admin.Notice
	add := func(level, code, text string, args ...any) {
		out = append(out, admin.Notice{Level: level, Code: code, Text: fmt.Sprintf(text, args...)})
	}
	h.log(add)
	h.parts(add)
	slices.SortStableFunc(out, func(a, b admin.Notice) int { return strings.Compare(a.Level, b.Level) }) // "error" before "warning"
	return slices.Clip(append([]admin.Notice{}, out...))
}

type adder func(level, code, text string, args ...any)

// log is about the audit log.
func (h *health) log(add adder) {
	s := h.state
	if s == nil {
		add("warning", "audit_state_unknown", "The state of the audit log could not be read. The log of this replica says why.")
	} else {
		late := max(5*time.Minute, 3*h.checkpoint)
		switch {
		case s.Checkpoint.IsZero() && s.Written:
			add("error", "checkpoint_late", "The audit log has no signed checkpoint. Until there is one, events can be removed without a trace.")
		case !s.Checkpoint.IsZero() && s.Now.Sub(s.Checkpoint) > late:
			add("error", "checkpoint_late", "The newest signed checkpoint of the audit log is %s old. What happened since can be removed without a trace.", ago(s.Now.Sub(s.Checkpoint)))
		}
		if s.DaysAhead < daysLow {
			add("error", "partitions_low", "The audit log has room for %s after today. When there is none, every call fails.", days(s.DaysAhead))
		}
		if len(s.Open) > openDays {
			add("warning", "no_retention", "The audit log has %d finished days that were never closed, the oldest is %s. Run `gatehouse audit retention` once a day: without it the log is not sealed and grows for ever.",
				len(s.Open), s.Open[0].Format(time.DateOnly))
		}
		if len(s.Unsealed) > 0 {
			add("warning", "unsealed_days", "Closed days of the audit log have no seal yet: %s. A gateway makes it within minutes, unless its signing key or the database is in trouble.", dates(s.Unsealed))
		}
		if len(s.Damaged) > 0 {
			add("error", "damaged_days", "Days of the audit log were sealed with findings: %s. Check them; they are not removed automatically.", dates(s.Damaged))
		}
		if s.Alarms > 0 {
			add("error", "log_changed", "The audit log was changed: events that a checkpoint had signed are gone. This was found %s, the last time on %s UTC.", times(s.Alarms), s.Alarmed.UTC().Format("2006-01-02 15:04"))
		}
		if s.Foreign > 0 {
			add("error", "foreign_checkpoints", "The table of checkpoints has %d rows that no gateway signed. Somebody else writes with the database login of the gateway.", s.Foreign)
		}
	}
	switch {
	case h.behindErr != nil:
		add("warning", "stream_unknown", "How far the event stream is behind could not be read.")
	case h.behind > streamLate:
		add("error", "stream_behind", "The receiver of the event stream is %s behind. Nothing is lost: the events are sent when it answers.", ago(h.behind))
	case !h.streaming && !h.logsAnchors:
		add("warning", "no_copy_outside", "No copy of the checkpoints leaves the database. Set audit.stream, or log_level to info and ship the log: otherwise the owner of the database can remove the end of the audit log.")
	}
	switch {
	case h.asOf.IsZero():
		add("warning", "figures_late", "The calls have not been counted yet.")
	case h.now.Sub(h.asOf) > figuresLate:
		add("warning", "figures_late", "The figures about calls are %s old.", ago(h.now.Sub(h.asOf)))
	}
}

// parts is about everything else.
func (h *health) parts(add adder) {
	if h.doubt != "" {
		add("error", "commits_lost", "The database lost commits: %s. What was taken away then, such as a token or a role, may be valid again. Look with `gatehouse restore check`, and end the matter with `gatehouse restore finish`.", h.doubt)
	}
	if len(h.broken) > 0 {
		names := make([]string, len(h.broken))
		for i, r := range h.broken {
			names[i] = r.Name
		}
		add("error", "broken_roles", "Roles cannot be read, and whoever has one of them is refused everything: %s.", some(names))
	}
	if len(h.leftOut) > 0 {
		add("warning", "membership_left_out", "A sign-in did not put people into a group that the sign-in provider names: %s. A role of the group forbids something, and nobody would be left who is allowed everything. "+
			"Give the role administrator to somebody else as well, or take that role from the group. The next sign-in tries again.", some(h.leftOut))
	}
	if h.rotation > 0 {
		var old []string
		for _, k := range h.keys {
			automatic := k.Purpose == keys.OAuthSigning || k.Purpose == keys.OAuthHMAC || k.Purpose == keys.StateSeal
			if automatic && k.Status == keys.Active && h.now.Sub(k.ChangedAt) > h.rotation+rotationLate {
				old = append(old, string(k.Purpose))
			}
		}
		if len(old) > 0 {
			add("warning", "keys_old", "Keys should have been changed by now: %s. The gateways do that by themselves, so look into their logs.", some(old))
		}
	}
	var unseen, settings []string
	for _, p := range h.peers {
		switch {
		case p.Up:
		case !p.Seen: // nothing has broken: an installation can name a role that it does not run, as the local stack does
			unseen, settings = append(unseen, p.Role), append(settings, "internal."+p.Role+"_addr")
		default:
			text := "This replica cannot reach the role %s"
			if !p.Since.IsZero() {
				text += " since " + p.Since.UTC().Format("2006-01-02 15:04") + " UTC"
			}
			add("error", "peer_down", text+". Its tools do not work.", p.Role)
		}
	}
	if len(unseen) > 0 {
		add("warning", "peer_unseen", "These roles have not answered since this replica started: %s. Their tools do not work. Start them, or, if you do not need them, remove %s from the configuration.",
			some(unseen), some(settings))
	}
	var alive, silent, versions []string
	for _, r := range h.replicas {
		if h.now.Sub(r.SeenAt) > replicaStale {
			silent = append(silent, r.Name)
			continue
		}
		alive = append(alive, r.Name)
		if !slices.Contains(versions, r.Version) {
			versions = append(versions, r.Version)
		}
	}
	if len(silent) > 0 {
		add("warning", "replica_silent", "Replicas have stopped without saying so, or cannot reach the database: %s.", some(silent))
	}
	if len(versions) > 1 {
		slices.Sort(versions)
		add("warning", "versions_differ", "Replicas run different versions: %s. That is fine during an upgrade and not for longer.", some(versions))
	}
	if len(alive) > 1 && !h.valkey {
		add("warning", "limits_not_shared", "%d replicas run without Valkey, so each counts limits for itself. Set valkey.addresses.", len(alive))
	}
	if !h.verifiedStore {
		add("warning", "database_unverified", "The connection to the database does not check whom it talks to. Use sslmode=verify-full in database.url, unless the network is trusted.")
	}
}

func ago(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

func days(n int) string {
	switch n {
	case 0:
		return "no day"
	case 1:
		return "one day"
	}
	return fmt.Sprintf("%d days", n)
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

func dates(all []time.Time) string {
	names := make([]string, len(all))
	for i, d := range all {
		names[i] = d.Format(time.DateOnly)
	}
	return some(names)
}

// some names the first few.
func some(names []string) string {
	if n := len(names) - namedAtMost; n > 0 {
		return strings.Join(names[:namedAtMost], ", ") + fmt.Sprintf(" and %d more", n)
	}
	return strings.Join(names, ", ")
}
