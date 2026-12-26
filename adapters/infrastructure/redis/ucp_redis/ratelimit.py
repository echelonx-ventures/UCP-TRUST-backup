"""Token buckets in Redis, shared by every replica. One Lua script makes each take atomic."""
from __future__ import annotations

import redis

from ucp_contracts import Invalid, RateLimiter, Unavailable

TAKE = """
local b = redis.call('HMGET', KEYS[1], 't', 'l')
local rate, burst, now, cost = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4])
local tokens, last = tonumber(b[1]), tonumber(b[2])
if tokens == nil then tokens = burst; last = now end
local dt = now - last
if dt < 0 then dt = 0 end
tokens = math.min(burst, tokens + dt / 1e9 * rate)
local ok = 0
local retry = 0
if tokens >= cost then ok = 1; tokens = tokens - cost else retry = (cost - tokens) / rate end
redis.call('HSET', KEYS[1], 't', tostring(tokens), 'l', tostring(math.max(last, now)))
redis.call('PEXPIRE', KEYS[1], math.ceil(burst / rate * 1000) + 1000)
return {ok, tostring(retry)}
"""


class RedisRateLimiter(RateLimiter):
    def __init__(self, url: str, prefix: str = "ucp"):
        self.r = redis.Redis.from_url(url)
        self.prefix = prefix
        self._take = self.r.register_script(TAKE)

    def take(self, key, rate, burst, now_ns, cost=1.0):
        if rate <= 0 or burst <= 0 or cost <= 0 or cost > burst:
            raise Invalid("rate, burst and cost must be positive, cost ≤ burst")
        try:
            ok, retry = self._take(keys=[f"{self.prefix}:rl:{key}"], args=[rate, burst, now_ns, cost])
        except redis.RedisError as e:
            raise Unavailable(f"rate limiter: {e}") from e
        return bool(ok), float(retry)

    def available(self, key, rate, burst, now_ns):
        try:
            t, last = self.r.hmget(f"{self.prefix}:rl:{key}", "t", "l")
        except redis.RedisError as e:
            raise Unavailable(f"rate limiter: {e}") from e
        if t is None:
            return float(burst)
        return min(burst, float(t) + max(0, now_ns - float(last)) / 1e9 * rate)
