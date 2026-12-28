-- name: Now :one
SELECT clock_timestamp()::timestamptz;

-- name: TryLock :one
SELECT pg_try_advisory_xact_lock(hashtextextended(@name::text, 0));

-- name: Lease :one
-- Takes the lease when nobody holds it. No row: somebody does. What came out of the last run stays until there is a new result.
INSERT INTO ops.leases AS l (name, holder, leased_until, started_at, started_by, state)
VALUES (@name, @holder, clock_timestamp() + make_interval(secs => @seconds::float8), clock_timestamp(), sqlc.narg('started_by'), @state)
ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, leased_until = excluded.leased_until, started_at = excluded.started_at,
  started_by = excluded.started_by, state = excluded.state
WHERE l.leased_until < clock_timestamp()
RETURNING started_at;

-- name: Renew :execrows
UPDATE ops.leases SET leased_until = clock_timestamp() + make_interval(secs => @seconds::float8), state = @state
WHERE name = @name AND holder = @holder;

-- name: Release :exec
UPDATE ops.leases SET leased_until = '-infinity', result = coalesce(sqlc.narg('result')::jsonb, result) WHERE name = @name AND holder = @holder;

-- name: GetLease :one
SELECT leased_until > clock_timestamp() AS held, started_at, started_by, state, result FROM ops.leases WHERE name = @name;

-- name: ReadByPerson :one
-- Whether the log already says that somebody read it in this way.
SELECT EXISTS (SELECT 1 FROM audit.events e WHERE e.person_id = @person_id::uuid AND e.agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid
  AND e.logged_at >= @since::timestamptz AND e.action = 'audit.read' AND e.detail::text = @detail::text);

-- name: ReadByAgent :one
SELECT EXISTS (SELECT 1 FROM audit.events e WHERE e.agent_id = @agent_id::uuid AND e.person_id IS NULL
  AND e.logged_at >= @since::timestamptz AND e.action = 'audit.read' AND e.detail::text = @detail::text);

-- name: Values :many
SELECT DISTINCT kind, value FROM ops.audit_values
WHERE @every_project::bool AND project_id <> ALL(@except::uuid[]) OR project_id = ANY(@projects::uuid[])
ORDER BY kind, value LIMIT @most::int;

-- name: AboutRows :one
-- What the planner thinks, which is good enough to say how far a check is. 0: nobody knows yet.
SELECT greatest(0, coalesce((SELECT c.reltuples FROM pg_catalog.pg_class c WHERE c.oid = to_regclass(@name::text)), 0))::bigint;

-- name: CountRequests :one
-- Clients that nobody has decided about, as in admin/clients.
SELECT count(*) FROM (SELECT FROM oauth.client_requests r
  WHERE NOT EXISTS (SELECT FROM oauth.clients c WHERE c.issuer = '' AND c.client_id = r.client_id) LIMIT @most::int) x;

-- name: LeftOut :many
-- People whom a sign-in did not put into a group that their provider names, see access.Join.
SELECT u.display_name AS person, g.name AS group_name FROM iam.left_out l
JOIN iam.users u ON u.id = l.user_id JOIN iam.groups g ON g.id = l.group_id
WHERE u.status = 'active' ORDER BY g.name, u.display_name, u.id LIMIT 200;

-- name: SignInsThatEnd :many
-- The connectors in use whose sign-in at their server is over, or will be soon without a way to renew it: in the last quarter of its time and at most a
-- day before, as on the page of the connector. One where nobody has signed in yet is not finished, and that is nothing to report.
SELECT c.slug, c.name, c.project_id, (i.state = 'ended' OR i.ends_at <= clock_timestamp())::boolean AS over, i.ends_at
FROM tools.sign_ins i JOIN tools.connectors c ON c.id = i.connector_id
WHERE c.status = 'active' AND (i.state = 'ended' OR i.ends_at <= clock_timestamp() + least(interval '1 day', (i.ends_at - i.signed_in_at) / 4))
ORDER BY c.name, c.slug LIMIT 200;

-- name: Replicas :many
SELECT name, version, started_at, seen_at FROM ops.replicas ORDER BY name, started_at LIMIT 200;

-- name: AsOf :one
-- The zero time: nothing was counted yet.
SELECT CASE WHEN isfinite(as_of) THEN as_of ELSE '0001-01-01 00:00:00+00' END::timestamptz AS as_of FROM ops.usage_state;

-- name: Hours :many
SELECT hour, sum(calls)::bigint AS calls, coalesce(sum(calls) FILTER (WHERE result = 'denied'), 0)::bigint AS denied,
  coalesce(sum(calls) FILTER (WHERE result = 'refused'), 0)::bigint AS refused,
  coalesce(sum(calls) FILTER (WHERE result = 'failed'), 0)::bigint AS failed
FROM ops.call_hours WHERE hour >= @since::timestamptz GROUP BY hour ORDER BY hour;

-- name: TopTools :many
-- The calls of each tool by result and by how long they took.
SELECT h.tool, h.result, h.took, sum(h.calls)::bigint AS calls FROM ops.call_hours h
JOIN (SELECT tool FROM ops.call_hours WHERE hour >= @since::timestamptz AND tool <> '' GROUP BY tool ORDER BY sum(calls) DESC, tool LIMIT @most::int) t ON t.tool = h.tool
WHERE h.hour >= @since::timestamptz GROUP BY h.tool, h.result, h.took ORDER BY h.tool, h.took, h.result;

-- name: Count :one
-- Adds what the chains have beyond their cursors to the hours and values, and moves the cursors, in one statement. All events of a chain lie
-- in the UTC day of its start, give or take the difference of two clocks. The limit leaves out the days before it; those after it are few,
-- and with both ends the planner prefers the index of the time and reads whole days. For the same reason todo looks for one row of each
-- chain in the order of the primary key: as EXISTS it becomes a join with the whole log. A chain is read without gaps: a row far ahead that
-- somebody forged must not hide the real events that are still to come.
WITH todo AS (
  SELECT w.writer_id, w.started_at, coalesce(c.seq, 0) AS seq FROM audit.writers w LEFT JOIN ops.usage_cursors c ON c.writer_id = w.writer_id
  CROSS JOIN LATERAL (SELECT 1 FROM audit.events e WHERE e.writer_id = w.writer_id AND e.seq > coalesce(c.seq, 0)
    AND e.logged_at >= w.started_at - interval '24 hours' ORDER BY e.seq, e.logged_at LIMIT 1) n
  WHERE w.started_at >= @since::timestamptz
  ORDER BY c.moved_at NULLS FIRST, w.writer_id LIMIT @chains::int
), fresh AS MATERIALIZED (
  SELECT t.writer_id, x.* FROM todo t CROSS JOIN LATERAL (
    SELECT y.*, dense_rank() OVER (ORDER BY y.seq) AS n FROM (
      SELECT e.seq, e.logged_at, e.project_id, e.action, e.tool, e.decision, e.status, e.duration_us FROM audit.events e
      WHERE e.writer_id = t.writer_id AND e.seq > t.seq AND e.logged_at >= t.started_at - interval '24 hours'
      ORDER BY e.seq, e.logged_at LIMIT @each::int) y) x
  WHERE x.seq = t.seq + x.n
), moved AS (
  INSERT INTO ops.usage_cursors AS u (writer_id, seq, moved_at)
  SELECT t.writer_id, greatest(t.seq, max(f.seq)), clock_timestamp() FROM todo t LEFT JOIN fresh f ON f.writer_id = t.writer_id GROUP BY t.writer_id, t.seq
  ON CONFLICT (writer_id) DO UPDATE SET seq = excluded.seq, moved_at = excluded.moved_at
), hours AS (
  INSERT INTO ops.call_hours AS h (hour, tool, result, took, calls)
  SELECT date_trunc('hour', f.logged_at, 'UTC'), CASE WHEN f.decision = 'allow' THEN coalesce(f.tool, '') ELSE '' END,
    CASE WHEN f.decision <> 'allow' THEN 'denied' WHEN f.status IN ('ok', 'refused') THEN f.status ELSE 'failed' END,
    CASE WHEN f.duration_us <= 100 THEN 0 ELSE least(120, ceil(4 * ln(f.duration_us / 100.0::float8) / ln(2.0::float8))) END::smallint, count(*)
  FROM fresh f WHERE f.action = 'tool:call' AND f.status <> 'started' GROUP BY 1, 2, 3, 4
  ON CONFLICT (hour, tool, result, took) DO UPDATE SET calls = h.calls + excluded.calls
), seen AS (
  INSERT INTO ops.audit_values AS v (kind, value, project_id, seen)
  SELECT k.kind, k.value, coalesce(f.project_id, '00000000-0000-0000-0000-000000000000'), max((f.logged_at AT TIME ZONE 'UTC')::date) FROM fresh f
  CROSS JOIN LATERAL (VALUES ('action', f.action), ('tool', CASE WHEN f.decision = 'allow' THEN f.tool END)) k(kind, value)
  WHERE k.value IS NOT NULL GROUP BY 1, 2, 3
  ON CONFLICT (kind, value, project_id) DO UPDATE SET seen = excluded.seen WHERE v.seen < excluded.seen
)
SELECT (SELECT count(*) FROM todo)::bigint AS chains, count(*)::bigint AS events, coalesce(max(f.n) >= @each::int, false)::boolean AS more FROM fresh f;

-- name: SetAsOf :exec
UPDATE ops.usage_state SET as_of = @as_of WHERE as_of < @as_of;

-- name: ForgetHours :exec
DELETE FROM ops.call_hours WHERE hour < @before::timestamptz;

-- name: ForgetCursors :exec
DELETE FROM ops.usage_cursors c WHERE NOT EXISTS (SELECT 1 FROM audit.writers w WHERE w.writer_id = c.writer_id AND w.started_at >= @before::timestamptz);

-- name: ForgetValues :exec
DELETE FROM ops.audit_values WHERE seen < @before::timestamptz::date;

-- name: ForgetLeases :exec
DELETE FROM ops.leases WHERE leased_until < @before::timestamptz AND started_at < @before::timestamptz AND result IS NULL;
