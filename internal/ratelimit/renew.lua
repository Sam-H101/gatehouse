-- Extends leases. A lease that is gone (Valkey was emptied or failed over) is put back, because its call still runs.
-- KEYS slot keys, ARGV 1 lease time in ms, 2.. lease ids (same order as KEYS)
local t = redis.call('TIME')
local expiry = t[1] * 1000 + math.floor(t[2] / 1000) + tonumber(ARGV[1])
for i = 1, #KEYS do
  redis.call('ZADD', KEYS[i], expiry, ARGV[i + 1])
  redis.call('PEXPIRE', KEYS[i], tonumber(ARGV[1]) + 1000)
end
return #KEYS
