-- Decides all limits of one call in one step. Either everything is taken or nothing is.
-- KEYS  rate keys, then slot keys, then quota keys
-- ARGV  1 number of rate keys, 2 number of slot keys, 3 lease id, 4 lease time in ms, 5 the day the seeds are for (0: none)
--       then per rate key: microseconds per call, burst in calls; per slot key: limit; per quota key: limit, seed
-- Answer: {1, 0, 0, day}            admitted
--         {0, key, wait in ms, day} refused by KEYS[key]
--         {2, key, 0, day}          today's count of KEYS[key] is not here: ask again with seeds
local t = redis.call('TIME')              -- one clock for all replicas
local now = t[1] * 1000000 + t[2]
local nowms = math.floor(now / 1000)
local day = math.floor(t[1] / 86400)
local nrate, nslot, lease, ttl, seedday = tonumber(ARGV[1]), tonumber(ARGV[2]), ARGV[3], tonumber(ARGV[4]), tonumber(ARGV[5])
local a = 6

local tats = {}
for i = 1, nrate do
  local step, burst = tonumber(ARGV[a]), tonumber(ARGV[a + 1])
  a = a + 2
  local tat = math.max(tonumber(redis.call('GET', KEYS[i]) or 0), now)
  -- A value further ahead than a used-up burst was written before the clock was set back. It is repaired at once and also when
  -- the call is refused, or everybody would be refused until the clock is there again.
  if tat > now + burst * step then
    tat = now + burst * step
    redis.call('SET', KEYS[i], string.format('%.0f', tat), 'PX', math.ceil(burst * step / 1000) + 1)
  end
  local wait = tat - (burst - 1) * step - now
  if wait > 0 then return {0, i, math.ceil(wait / 1000), day} end
  tats[i] = tat + step
end

for i = nrate + 1, nrate + nslot do
  redis.call('ZREMRANGEBYSCORE', KEYS[i], '-inf', nowms)   -- leases of replicas that died
  -- Leases from before the clock was set back: those of a dead replica would count until the clock is there again. The next renewal
  -- puts back those of calls that still run.
  redis.call('ZREMRANGEBYSCORE', KEYS[i], string.format('(%.0f', nowms + 2 * ttl), '+inf')
  if redis.call('ZCARD', KEYS[i]) >= tonumber(ARGV[a]) then return {0, i, 0, day} end
  a = a + 1
end

local used = {}
for i = nrate + nslot + 1, #KEYS do
  local max, seed = tonumber(ARGV[a]), tonumber(ARGV[a + 1])
  a = a + 2
  -- The day is part of the value, so yesterday's count can never go on as today's, however the key expires.
  local d, n = string.match(redis.call('GET', KEYS[i]) or '', '^(%d+):(%d+)$')
  if tonumber(d) == day then
    n = tonumber(n)
  elseif seedday == day then
    n = seed
  else
    return {2, i, 0, day}
  end
  if n >= max then return {0, i, (day + 1) * 86400000 - nowms, day} end
  used[i] = n + 1
end

for i = 1, nrate do
  -- %.0f: tostring() would round to 14 digits, and a time in microseconds has 16
  redis.call('SET', KEYS[i], string.format('%.0f', tats[i]), 'PX', math.ceil((tats[i] - now) / 1000) + 1)
end
for i = nrate + 1, nrate + nslot do
  redis.call('ZADD', KEYS[i], nowms + ttl, lease)
  redis.call('PEXPIRE', KEYS[i], ttl + 1000)
end
for i = nrate + nslot + 1, #KEYS do
  redis.call('SET', KEYS[i], string.format('%.0f:%.0f', day, used[i]), 'PXAT', string.format('%.0f', (day + 1) * 86400000 + 60000))
end
return {1, 0, 0, day}
