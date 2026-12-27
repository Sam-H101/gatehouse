-- name: EnsurePartitions :one
SELECT audit.ensure_partitions((now() AT TIME ZONE 'UTC')::date, @days::int)::int;

-- name: Days :many
-- The partitions that exist. ensure_partitions gives them their names.
SELECT (to_date(right(c.relname::text, 8), 'YYYYMMDD')::timestamp AT TIME ZONE 'UTC')::timestamptz AS day,
  EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.conrelid = c.oid AND k.conname = 'day_closed') AS closed
FROM pg_catalog.pg_inherits i JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
WHERE i.inhparent = to_regclass('audit.events') AND c.relname ~ '^events_[0-9]{8}$'
ORDER BY c.relname;

-- name: Now :one
SELECT clock_timestamp()::timestamptz;

-- name: OpenChain :one
INSERT INTO audit.writers (replica, boot_id, lane, genesis) VALUES (@replica, @boot_id, @lane, @genesis) RETURNING writer_id;

-- name: StoredHash :one
SELECT hash FROM audit.events WHERE writer_id = @writer_id AND seq = @seq AND logged_at = @logged_at;

-- name: Chains :many
SELECT writer_id, replica, boot_id, lane, genesis FROM audit.writers ORDER BY writer_id;

-- name: OlderChainExists :one
SELECT EXISTS (SELECT 1 FROM audit.writers WHERE started_at < clock_timestamp() - interval '1 hour');

-- name: TryLock :one
SELECT pg_try_advisory_xact_lock(hashtextextended(@name::text, 0));

-- name: NewestCheckpoints :many
SELECT id, checkpoint_no, body, key_id, signature, db_time FROM audit.checkpoints
WHERE checkpoint_no < @below::bigint OR checkpoint_no = @below AND id > @after::bigint
ORDER BY checkpoint_no DESC, id LIMIT @most::int;

-- name: AlarmCheckpoints :many
-- The condition is that of the partial index.
SELECT id, checkpoint_no, body, key_id, signature, db_time FROM audit.checkpoints
WHERE position('"alarms":[' IN body) > 0 ORDER BY id DESC LIMIT @most::int;

-- name: HasEvents :one
SELECT EXISTS (SELECT 1 FROM audit.events);

-- name: CheckpointExists :one
SELECT EXISTS (SELECT 1 FROM audit.checkpoints WHERE checkpoint_no = @checkpoint_no AND sha256(convert_to(body, 'UTF8')) = @hash::bytea);

-- name: CheckpointPage :many
SELECT id, checkpoint_no, body, key_id, signature, db_time FROM audit.checkpoints
WHERE (checkpoint_no > @above::bigint OR checkpoint_no = @above AND id > @after::bigint)
  AND db_time >= @from_time::timestamptz AND db_time < @to_time::timestamptz
ORDER BY checkpoint_no, id LIMIT @most::int;

-- name: AddCheckpoint :one
INSERT INTO audit.checkpoints (checkpoint_no, body, key_id, signature) VALUES (@checkpoint_no, @body, @key_id, @signature)
RETURNING db_time;

-- name: SealsOfDay :many
SELECT seal_no, body, key_id, signature, sealed_at FROM audit.seals WHERE day = @day ORDER BY seal_no;

-- name: AddSeal :one
INSERT INTO audit.seals (day, body, key_id, signature) VALUES (@day, @body, @key_id, @signature) RETURNING seal_no;

-- name: DroppedDays :many
SELECT day FROM audit.dropped ORDER BY day;

-- name: Export :one
SELECT seal_no, location, sha256, confirmed_at FROM audit.exports WHERE day = @day;

-- name: ConfirmExport :exec
INSERT INTO audit.exports (day, seal_no, location, sha256) VALUES (@day, @seal_no, @location, @sha256);

-- name: CloseDay :exec
SELECT audit.close_day(@day::date);

-- name: DropDay :exec
SELECT audit.drop_day(@day::date);

-- name: MinRetention :one
SELECT extract(epoch FROM min_retention)::bigint FROM audit.settings;

-- name: LeaseStream :one
-- Takes or renews the lease. No row: another replica holds it.
SELECT began::timestamptz AS since FROM audit.lease_stream(@name::text, @holder::uuid, @seconds::float8) began WHERE began IS NOT NULL;

-- name: ReleaseStream :exec
SELECT audit.release_stream(@name::text, @holder::uuid);

-- name: MoveCursors :one
SELECT audit.move_cursors(@name::text, @holder::uuid, @chains::bigint[], @seqs::bigint[], @ended::boolean[])::boolean AS moved;

-- name: StreamSince :one
SELECT since FROM audit.streams WHERE name = @name;

-- name: NewCheckpoints :many
-- Checkpoints that a stream has not sent yet. Real ones are written one after the other, so their ids are in commit order.
SELECT id, checkpoint_no, body, key_id, signature FROM audit.checkpoints
WHERE id > coalesce((SELECT c.seq FROM audit.cursors c WHERE c.stream = @stream AND c.writer_id = 0), 0) AND db_time >= @since::timestamptz
ORDER BY id LIMIT @most::int;

-- name: ChainEnd :one
SELECT count(*) AS events, coalesce(max(e.seq), 0)::bigint AS newest FROM audit.events e
WHERE e.writer_id = @writer_id AND e.seq > @after::bigint AND e.logged_at >= @since::timestamptz;

-- name: ChainEnds :many
-- The newest event of every chain in a time span.
SELECT w.writer_id, e.seq FROM audit.writers w CROSS JOIN LATERAL (
  SELECT e.seq FROM audit.events e WHERE e.writer_id = w.writer_id AND e.logged_at >= @from_time::timestamptz AND e.logged_at < @to_time::timestamptz
  ORDER BY e.seq DESC LIMIT 1) e
WHERE w.started_at >= @from_time::timestamptz - interval '2 days' ORDER BY w.writer_id;

-- name: OutsideCopy :one
-- When the newest checkpoint was stored that somebody outside has confirmed: a receiver of the stream, or the retention job with its file.
-- 1970: nobody has.
SELECT greatest(to_timestamp(0),
  (SELECT max(p.db_time) FROM audit.cursors c JOIN audit.checkpoints p ON p.id = c.seq WHERE c.writer_id = 0),
  (SELECT stored_at FROM audit.copies))::timestamptz AS newest, clock_timestamp()::timestamptz AS now;

-- name: Copied :exec
SELECT audit.copied(@checkpoint_no::bigint, @stored_at::timestamptz);

-- name: CheckpointID :one
SELECT id FROM audit.checkpoints WHERE checkpoint_no = @checkpoint_no AND sha256(convert_to(body, 'UTF8')) = @hash::bytea ORDER BY id LIMIT 1;

-- name: CheckpointsAfter :many
SELECT id, checkpoint_no, body, key_id, signature, db_time FROM audit.checkpoints WHERE id > @after::bigint ORDER BY id LIMIT @most::int;
