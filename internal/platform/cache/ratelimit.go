package cache

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// fixedWindowScript increments a counter and sets its expiry on first use.
//
// Lua rather than INCR followed by EXPIRE from Go, because those two commands
// are not atomic: a process that dies between them leaves a key with no TTL,
// and that key then blocks the client forever. Redis runs the whole script as
// one operation, so the counter and its lifetime are created together.
//
// The algorithm is a fixed window, and its known weakness is worth stating:
// a client can send `limit` requests in the last instant of one window and
// `limit` more in the first instant of the next, so the true worst case is
// twice the configured rate over a window boundary. A sliding-window log or a
// GCRA would fix that, at the cost of more memory per key and a script nobody
// on the team can read at a glance.
//
// For what this limiter is for, 2x at a boundary does not matter. The login
// limiter exists to make credential stuffing uneconomic — five attempts a
// minute versus ten changes nothing for an attacker who needs thousands — and
// the global limiter exists to stop one client saturating the service. Neither
// is a billing meter. Revisit this if a limit ever becomes contractual.
var fixedWindowScript = redis.NewScript(`
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  -- A key with no TTL would never reset. Repair rather than leak.
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return {current, ttl}
`)

// Decision is the outcome of a rate-limit check.
type Decision struct {
	Allowed   bool
	Limit     int
	Remaining int
	// RetryAfter is how long until the window resets. It is only meaningful
	// when Allowed is false.
	RetryAfter time.Duration
}

// RateLimiter counts requests per key in a fixed window.
type RateLimiter struct {
	client *Client
}

func NewRateLimiter(c *Client) *RateLimiter { return &RateLimiter{client: c} }

// Allow records one request against key and reports whether it may proceed.
//
// Failure policy: if Redis is unreachable or the script errors, the request is
// ALLOWED. This is the uncomfortable choice and it is made deliberately.
// Failing closed would mean a Redis outage takes down login for everyone,
// turning a degraded cache into a total outage; failing open means that during
// that outage an attacker is unmetered. The second is survivable and the first
// is not — but it does mean Redis availability is a security control, which is
// exactly why Open() treats an unreachable Redis at startup as fatal and why
// the warning below should be alerted on rather than merely logged.
func (l *RateLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) Decision {
	allow := Decision{Allowed: true, Limit: limit, Remaining: limit}

	if !l.client.enabled || limit <= 0 || window <= 0 {
		return allow
	}

	res, err := fixedWindowScript.Run(ctx, l.client.rdb,
		[]string{"ratelimit:" + key},
		window.Milliseconds(),
	).Int64Slice()
	if err != nil || len(res) != 2 {
		l.client.log.Warn().Err(err).
			Msg("rate limiter unavailable; allowing request")
		return allow
	}

	count, ttlMillis := res[0], res[1]
	remaining := limit - int(count)
	if remaining < 0 {
		remaining = 0
	}

	if count > int64(limit) {
		return Decision{
			Allowed:    false,
			Limit:      limit,
			Remaining:  0,
			RetryAfter: time.Duration(ttlMillis) * time.Millisecond,
		}
	}

	return Decision{Allowed: true, Limit: limit, Remaining: remaining}
}
