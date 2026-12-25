-- Raises today's counts to what the database knows. They are behind it after calls that replicas admitted from memory, and
-- after Valkey was emptied and filled again from a database that some replica had not written to yet.
-- KEYS quota keys, ARGV 1 the day of the totals, 2.. totals (same order as KEYS)
local t = redis.call('TIME')
local day = math.floor(t[1] / 86400)
if day ~= tonumber(ARGV[1]) then return 0 end
local raised = 0
for i = 1, #KEYS do
  local d, n = string.match(redis.call('GET', KEYS[i]) or '', '^(%d+):(%d+)$')
  local total = tonumber(ARGV[i + 1])
  if tonumber(d) == day and tonumber(n) < total then
    redis.call('SET', KEYS[i], string.format('%.0f:%.0f', day, total), 'PXAT', string.format('%.0f', (day + 1) * 86400000 + 60000))
    raised = raised + 1
  end
end
return raised
