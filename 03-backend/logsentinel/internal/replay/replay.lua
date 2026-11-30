-- LogSentinel v2 Module II replay gate: one atomic check-and-insert.
--
-- One partition of the gate = 13 time buckets of 10 s (the 120 s validity
-- window plus the current bucket). Each time bucket is a Cuckoo filter stored
-- as a string: NB buckets x 4 slots x 4-byte fingerprints (all zero = empty),
-- plus a Bloom filter that takes any fingerprint the cuckoo table cannot place
-- after MAXKICKS relocations ("Bloom-backed"): the gate never forgets an id.
--
-- KEYS[1..13]  cuckoo keys, oldest bucket first; KEYS[13] is the current one
-- KEYS[14..26] the matching Bloom keys
-- ARGV[1] fingerprint (4 bytes, never all zero)   ARGV[2] primary bucket index i1
-- ARGV[3] NB (power of two)   ARGV[4] MAXKICKS   ARGV[5] TTL ms   ARGV[6] Bloom bits (power of two)
-- Returns 0 = seen before (replay), 1 = new (stored in cuckoo), 2 = new (stored in Bloom).

local fp, i1 = ARGV[1], tonumber(ARGV[2])
local nb, maxkicks, ttl, mbits = tonumber(ARGV[3]), tonumber(ARGV[4]), tonumber(ARGV[5]), tonumber(ARGV[6])
local ZERO = string.rep('\0', 4)
local band, bxor, lshift, rshift, bor = bit.band, bit.bxor, bit.lshift, bit.rshift, bit.bor

local function xorshift(x)
  x = bxor(x, lshift(x, 13)); x = bxor(x, rshift(x, 17)); return bxor(x, lshift(x, 5))
end
local function fpnum(f)
  local a, b, c, d = string.byte(f, 1, 4)
  return bor(lshift(a, 24), lshift(b, 16), lshift(c, 8), d)
end
-- partial-key cuckoo hashing: the alternate bucket depends only on the fingerprint
local function alt(i, f) return bxor(i, band(xorshift(fpnum(f)), nb - 1)) end

local function bucket(key, i)
  local s = redis.call('GETRANGE', key, i * 16, i * 16 + 15)
  if #s < 16 then s = s .. string.rep('\0', 16 - #s) end
  return s
end
local function has(key, i, f)
  local s = bucket(key, i)
  for slot = 0, 3 do if string.sub(s, slot * 4 + 1, slot * 4 + 4) == f then return true end end
  return false
end
local function bloomPositions(f)
  local x, out = fpnum(f), {}
  for j = 1, 3 do x = xorshift(bxor(x, j)); out[j] = band(x, mbits - 1) end
  return out
end
local function bloomHas(key, f)
  for _, p in ipairs(bloomPositions(f)) do
    if redis.call('GETBIT', key, p) == 0 then return false end
  end
  return true
end

-- 1. Seen in any live bucket?
local i2 = alt(i1, fp)
for k = 1, 13 do
  if has(KEYS[k], i1, fp) or has(KEYS[k], i2, fp) then return 0 end
  if bloomHas(KEYS[13 + k], fp) then return 0 end
end

-- 2. Insert into the current bucket.
local cur, bloom = KEYS[13], KEYS[26]
local function place(i, f)
  local s = bucket(cur, i)
  for slot = 0, 3 do
    if string.sub(s, slot * 4 + 1, slot * 4 + 4) == ZERO then
      redis.call('SETRANGE', cur, i * 16 + slot * 4, f)
      return true
    end
  end
  return false
end
local result = 1
if not (place(i1, fp) or place(i2, fp)) then
  local i, f = i2, fp
  local placed = false
  for k = 1, maxkicks do
    local slot = k % 4
    local s = bucket(cur, i)
    local victim = string.sub(s, slot * 4 + 1, slot * 4 + 4)
    redis.call('SETRANGE', cur, i * 16 + slot * 4, f)
    f = victim
    i = alt(i, f)
    if place(i, f) then placed = true; break end
  end
  if not placed then -- the homeless fingerprint goes to the Bloom filter
    for _, p in ipairs(bloomPositions(f)) do redis.call('SETBIT', bloom, p, 1) end
    redis.call('PEXPIRE', bloom, ttl)
    result = 2
  end
end
redis.call('PEXPIRE', cur, ttl)
return result
