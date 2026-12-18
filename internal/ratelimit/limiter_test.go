package ratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

func TestLimiterWriteBurstTenantIsolationAndFailClosed(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{
		Addr:        mr.Addr(),
		DialTimeout: 200 * time.Millisecond,
		ReadTimeout: 200 * time.Millisecond,
		MaxRetries:  0,
	})
	defer client.Close()

	cfg := Config{
		ReadLimit:       10,
		WriteLimit:      5,
		Window:          time.Minute,
		FailClosedRead:  true,
		FailClosedWrite: true,
	}
	lim := NewLimiter(client, cfg)
	ctx := context.Background()

	tenantA := uuid.New()
	tenantB := uuid.New()

	// First 5 writes succeed for Tenant A.
	for i := 1; i <= 5; i++ {
		res, err := lim.Allow(ctx, tenantA, "agent-1", "write")
		if err != nil || !res.Allowed {
			t.Fatalf("write %d should be allowed, got res=%+v err=%v", i, res, err)
		}
	}
	// 6th write rejected.
	res, err := lim.Allow(ctx, tenantA, "agent-1", "write")
	if err != nil || res.Allowed {
		t.Fatalf("write 6 should be rejected, got res=%+v err=%v", res, err)
	}

	// Tenant B quota is completely unaffected.
	resB, err := lim.Allow(ctx, tenantB, "agent-1", "write")
	if err != nil || !resB.Allowed {
		t.Fatalf("tenantB write should be allowed, got res=%+v err=%v", resB, err)
	}

	// Killing Redis must fail closed for writes.
	mr.Close()
	resDown, err := lim.Allow(ctx, tenantB, "agent-1", "write")
	if err == nil || resDown.Allowed {
		t.Fatalf("expected fail-closed rejection when Redis is down, got res=%+v err=%v", resDown, err)
	}
}
