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

-- name: SealsBefore :many
-- Newest day first, a page at a time.
SELECT day, seal_no, body, key_id, signature FROM audit.seals
WHERE day < @day OR day = @day AND seal_no > @after::bigint
ORDER BY day DESC, seal_no LIMIT @most::int;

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
INSERT INTO audit.streams AS s (name, holder, leased_until)
VALUES (@name, @holder, clock_timestamp() + make_interval(secs => @seconds::float8))
ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, leased_until = excluded.leased_until
WHERE s.holder = excluded.holder OR s.leased_until < clock_timestamp()
RETURNING since;

-- name: ReleaseStream :exec
UPDATE audit.streams SET leased_until = '-infinity' WHERE name = @name AND holder = @holder;

-- name: HoldsStream :one
-- Locks the lease until the end of the transaction, so that cursors move only while it is held.
SELECT leased_until > clock_timestamp() AS held FROM audit.streams WHERE name = @name AND holder = @holder FOR UPDATE;

-- name: MoveCursor :exec
INSERT INTO audit.cursors AS c (stream, writer_id, seq, finished) VALUES (@stream, @writer_id, @seq, @finished)
ON CONFLICT (stream, writer_id) DO UPDATE SET seq = excluded.seq, finished = excluded.finished, moved_at = clock_timestamp()
WHERE excluded.seq >= c.seq;

-- name: NewCheckpoints :many
-- Checkpoints that a stream has not sent yet. Real ones are written one after the other, so their ids are in commit order.
SELECT id, checkpoint_no, body, key_id, signature FROM audit.checkpoints
WHERE id > coalesce((SELECT c.seq FROM audit.cursors c WHERE c.stream = @stream AND c.writer_id = 0), 0) AND db_time >= @since::timestamptz
ORDER BY id LIMIT @most::int;
