package audit

import (
	"context"
	"fmt"
	"time"
	"uuid"
)

// Something that changes data is in the log twice: before it begins, and when it has ended. The two have the same request, the same action and
// are about the same thing. The request alone would not do: one of them can change several things.

const (
	// pairTime is how far apart the two can lie. The longest thing with a start, an export, takes an hour.
	pairTime = 2 * time.Hour
	// skew is how much the times of two chains can differ, so that the end seems to come first.
	skew = time.Minute
)

// once leaves out every start whose end the log has. With a time, the end must have been logged before it: somebody who looks at the hour in which
// something began would otherwise see nothing of it.
func (q *query) once(before time.Time) {
	const end = `(e.status <> 'started' OR e.request_id = '00000000-0000-0000-0000-000000000000' OR NOT EXISTS (SELECT 1 FROM audit.events o
		WHERE o.request_id = e.request_id AND o.status <> 'started' AND o.action = e.action AND o.tool IS NOT DISTINCT FROM e.tool
			AND o.resource IS NOT DISTINCT FROM e.resource AND o.logged_at >= e.logged_at - ?::interval AND o.logged_at < e.logged_at + ?::interval`
	if before.IsZero() {
		q.add(end+"))", skew, pairTime)
	} else {
		q.add(end+" AND o.logged_at < ?))", skew, pairTime, before)
	}
}

// Others finds the other halves of events: the end of a start, and the start of an end. The keys are the ids of the given events. An event without
// another half is not among them: a call that changes nothing has no start, and what still runs has no end.
func (r *Reader) Others(ctx context.Context, events []Entry) (map[uuid.UUID]Entry, error) {
	var requests []uuid.UUID
	var actions, tools, resources []string
	var starts []bool
	var since, until []time.Time
	for i := range events {
		e := &events[i]
		if e.RequestID == (uuid.UUID{}) {
			continue
		}
		from, to := e.LoggedAt.Add(-pairTime), e.LoggedAt.Add(skew)
		if e.Status == Started {
			from, to = e.LoggedAt.Add(-skew), e.LoggedAt.Add(pairTime)
		}
		requests, actions, tools, resources = append(requests, e.RequestID), append(actions, e.Action), append(tools, e.Tool), append(resources, e.Resource)
		starts, since, until = append(starts, e.Status == Started), append(since, from), append(until, to)
	}
	others := map[uuid.UUID]Entry{}
	if len(requests) == 0 {
		return others, nil
	}
	q, err := r.query(&Filter{})
	if err != nil {
		return nil, err
	}
	n := len(q.args)
	q.add(`e.request_id = m.request AND (e.status = 'started') <> m.start AND e.action = m.action AND coalesce(e.tool, '') = m.tool
		AND coalesce(e.resource, '') = m.resource AND e.logged_at >= m.since AND e.logged_at < m.until`)
	leave, err := r.search(ctx)
	if err != nil {
		return nil, err
	}
	defer leave()
	found, err := r.read(ctx, fmt.Sprintf(`SELECT %s FROM unnest($%d::uuid[], $%d::text[], $%d::text[], $%d::text[], $%d::boolean[], $%d::timestamptz[], $%d::timestamptz[])
			m(request, action, tool, resource, start, since, until)
		CROSS JOIN LATERAL (SELECT * FROM audit.events e%s ORDER BY e.logged_at LIMIT 1) e`, selected, n+1, n+2, n+3, n+4, n+5, n+6, n+7, q),
		append(q.args, requests, actions, tools, resources, starts, since, until))
	if err != nil {
		return nil, err
	}
	type half struct {
		request                uuid.UUID
		action, tool, resource string
		start                  bool
	}
	by := make(map[half]Entry, len(found))
	for i := range found {
		o := found[i].entry()
		by[half{o.RequestID, o.Action, o.Tool, o.Resource, o.Status == Started}] = o
	}
	for i := range events {
		e := &events[i]
		if o, ok := by[half{e.RequestID, e.Action, e.Tool, e.Resource, e.Status != Started}]; ok {
			others[e.ID] = o
		}
	}
	return others, nil
}
