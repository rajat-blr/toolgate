package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// Atomic sliding-window limiter using a Redis sorted set.
// KEYS[1]: limiter key
// ARGV[1]: nowMs
// ARGV[2]: windowMs
// ARGV[3]: limit
// ARGV[4]: unique member
var slidingWindowLua = redis.NewScript(`
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
  return {0, count}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window + 1000)
return {1, count + 1}
`)

// Config controls sliding-window limits per tool class.
type Config struct {
	ReadLimit       int
	WriteLimit      int
	Window          time.Duration
	FailClosedRead  bool
	FailClosedWrite bool
}

func DefaultConfig() Config {
	return Config{
		ReadLimit:       60,
		WriteLimit:      5,
		Window:          time.Minute,
		FailClosedRead:  true,
		FailClosedWrite: true,
	}
}

// Result reports whether a request is permitted by the rate limiter.
type Result struct {
	Allowed   bool
	Count     int64
	Limit     int
	Remaining int
	FailOpen  bool
}

// Limiter enforces per-tenant, per-agent, per-tool-class sliding-window limits in Redis.
type Limiter struct {
	client *redis.Client
	cfg    Config
}

func NewLimiter(client *redis.Client, cfg Config) *Limiter {
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	if cfg.ReadLimit <= 0 {
		cfg.ReadLimit = 60
	}
	if cfg.WriteLimit <= 0 {
		cfg.WriteLimit = 5
	}
	return &Limiter{client: client, cfg: cfg}
}

// Allow checks and consumes one unit from the caller's sliding window budget.
func (l *Limiter) Allow(ctx context.Context, tenantID uuid.UUID, agentID, toolClass string) (Result, error) {
	limit := l.cfg.ReadLimit
	failClosed := l.cfg.FailClosedRead
	if toolClass == "write" {
		limit = l.cfg.WriteLimit
		failClosed = l.cfg.FailClosedWrite
	}

	if l.client == nil {
		if failClosed {
			return Result{Allowed: false, Limit: limit}, fmt.Errorf("redis limiter unavailable (fail-closed)")
		}
		return Result{Allowed: true, Limit: limit, Remaining: limit, FailOpen: true}, nil
	}

	key := fmt.Sprintf("rl:%s:%s:%s", tenantID.String(), agentID, toolClass)
	nowMs := time.Now().UTC().UnixMilli()
	member := fmt.Sprintf("%d-%s", nowMs, uuid.NewString())

	raw, err := slidingWindowLua.Run(ctx, l.client, []string{key}, nowMs, l.cfg.Window.Milliseconds(), limit, member).Slice()
	if err != nil {
		if failClosed {
			return Result{Allowed: false, Limit: limit}, fmt.Errorf("redis rate limit error (fail-closed): %w", err)
		}
		return Result{Allowed: true, Limit: limit, Remaining: limit, FailOpen: true}, nil
	}

	allowed := raw[0].(int64) == 1
	count := raw[1].(int64)
	rem := limit - int(count)
	if rem < 0 {
		rem = 0
	}
	return Result{
		Allowed:   allowed,
		Count:     count,
		Limit:     limit,
		Remaining: rem,
	}, nil
}
