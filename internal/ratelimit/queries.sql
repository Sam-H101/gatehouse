-- name: QuotaUse :many
SELECT counter, used FROM tools.quota_use WHERE day = @day AND counter = ANY(@counters::text[]);

-- The order makes replicas that write the same counters at the same time lock the rows one after the other.
-- name: AddQuotaUse :many
INSERT INTO tools.quota_use AS q (day, counter, used)
SELECT unnest(@days::date[]) AS d, unnest(@counters::text[]) AS c, unnest(@uses::bigint[])
ORDER BY d, c
ON CONFLICT (day, counter) DO UPDATE SET used = q.used + excluded.used
RETURNING day, counter, used;

-- name: LockQuotaPrune :one
SELECT pg_try_advisory_xact_lock(hashtextextended('ratelimit.quota_prune', 0));

-- name: DeleteOldQuotaUse :execrows
DELETE FROM tools.quota_use WHERE day < @before;
