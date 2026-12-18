package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rajat-blr/toolgate/internal/approval"
	"github.com/rajat-blr/toolgate/internal/policy"
	"github.com/rajat-blr/toolgate/internal/proxy"
	"github.com/rajat-blr/toolgate/internal/store"
	"github.com/rajat-blr/toolgate/internal/telemetry"
	"github.com/redis/go-redis/v9"
)

func main() {
	addr := flag.String("addr", ":8081", "control-plane listen address")
	dsn := flag.String("dsn", os.Getenv("TOOLGATE_DATABASE_URL"), "PostgreSQL DSN")
	redisAddr := flag.String("redis", os.Getenv("TOOLGATE_REDIS_ADDR"), "Redis address")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *dsn == "" {
		log.Fatal("TOOLGATE_DATABASE_URL (or --dsn) is required for standalone control-plane")
	}
	pool, err := pgxpool.New(ctx, *dsn)
	if err != nil {
		log.Fatalf("connect postgres: %v", err)
	}
	defer pool.Close()

	var rdb *redis.Client
	if *redisAddr != "" {
		rdb = redis.NewClient(&redis.Options{Addr: *redisAddr})
		defer rdb.Close()
	}

	st := store.NewPostgresStore(pool)
	polEngine, err := policy.NewEngine()
	if err != nil {
		log.Fatalf("init policy engine: %v", err)
	}
	if all, err := st.ListAllEnabledPolicies(ctx); err == nil {
		_ = polEngine.Reload(all)
	}
	gate := approval.NewGate(st, rdb, 5*time.Minute, os.Getenv("TOOLGATE_APPROVAL_WEBHOOK_URL"))
	cp := proxy.NewControlPlane(st, polEngine, gate, telemetry.NewMetrics())

	srv := &http.Server{
		Addr:              *addr,
		Handler:           cp.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("toolgate standalone control-plane listening on %s", *addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("control-plane failed: %v", err)
		}
	}()
	<-ctx.Done()
	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shCtx)
}
