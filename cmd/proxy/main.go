package main

import (
	"context"
	"crypto/sha256"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rajat-blr/toolgate/internal/approval"
	"github.com/rajat-blr/toolgate/internal/auth"
	"github.com/rajat-blr/toolgate/internal/demo"
	"github.com/rajat-blr/toolgate/internal/policy"
	"github.com/rajat-blr/toolgate/internal/proxy"
	"github.com/rajat-blr/toolgate/internal/ratelimit"
	"github.com/rajat-blr/toolgate/internal/sanitizer"
	"github.com/rajat-blr/toolgate/internal/store"
	"github.com/rajat-blr/toolgate/internal/telemetry"
	"github.com/rajat-blr/toolgate/internal/vault"
	"github.com/redis/go-redis/v9"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := flag.String("addr", envOr("TOOLGATE_PROXY_ADDR", ":8080"), "proxy listen address")
	controlAddr := flag.String("control-addr", envOr("TOOLGATE_CONTROL_ADDR", ":8081"), "embedded control-plane address (empty to disable)")
	dsn := flag.String("dsn", os.Getenv("TOOLGATE_DATABASE_URL"), "PostgreSQL DSN (empty uses in-memory store)")
	redisAddr := flag.String("redis", os.Getenv("TOOLGATE_REDIS_ADDR"), "Redis address (e.g. 127.0.0.1:6379)")
	jwtSecret := flag.String("jwt-secret", envOr("TOOLGATE_JWT_SECRET", "toolgate-dev-jwt-secret-change-me"), "HS256 JWT secret")
	kekPass := flag.String("kek", envOr("TOOLGATE_MASTER_KEK", "toolgate-dev-master-kek-32-bytes"), "Master KEK seed")
	seedDemo := flag.Bool("seed-demo", envOr("TOOLGATE_SEED_DEMO", "true") == "true", "Seed demo tenants, manifests, and CEL policies")
	allowLoopback := flag.Bool("allow-loopback", envOr("TOOLGATE_ALLOW_LOOPBACK", "true") == "true", "Allow allowlisted loopback upstreams (for local demo)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var st store.Store
	if *dsn != "" {
		pool, err := pgxpool.New(ctx, *dsn)
		if err != nil {
			log.Fatalf("connect postgres: %v", err)
		}
		defer pool.Close()
		st = store.NewPostgresStore(pool)
		log.Printf("using PostgreSQL RLS store")
	} else {
		st = store.NewMemoryStore()
		log.Printf("using in-memory store (set TOOLGATE_DATABASE_URL for PostgreSQL RLS)")
	}

	var rdb *redis.Client
	if *redisAddr != "" {
		rdb = redis.NewClient(&redis.Options{
			Addr:        *redisAddr,
			DialTimeout: 2 * time.Second,
			ReadTimeout: 2 * time.Second,
		})
		defer rdb.Close()
		log.Printf("using Redis at %s", *redisAddr)
	}

	verifier, err := auth.NewHMACVerifier([]byte(*jwtSecret), "toolgate")
	if err != nil {
		log.Fatalf("init auth verifier: %v", err)
	}

	polEngine, err := policy.NewEngine()
	if err != nil {
		log.Fatalf("init policy engine: %v", err)
	}

	kekSum := sha256.Sum256([]byte(*kekPass))
	vlt, err := vault.NewVault(kekSum[:], 1)
	if err != nil {
		log.Fatalf("init vault: %v", err)
	}

	if *seedDemo {
		if err := demo.Seed(ctx, st, vlt, polEngine, demo.SeedConfig{
			PostgresMCPURL: envOr("MCP_POSTGRES_URL", "http://127.0.0.1:9101/mcp"),
			CommsMCPURL:    envOr("MCP_COMMS_URL", "http://127.0.0.1:9102/mcp"),
		}); err != nil {
			log.Fatalf("seed demo: %v", err)
		}
		log.Printf("seeded demo tenants: acme (%s), globex (%s)", demo.TenantAcmeID, demo.TenantGlobexID)
	} else {
		all, err := st.ListAllEnabledPolicies(ctx)
		if err != nil {
			log.Fatalf("load policies: %v", err)
		}
		if err := polEngine.Reload(all); err != nil {
			log.Fatalf("compile policies: %v", err)
		}
	}

	rlCfg := ratelimit.DefaultConfig()
	if rdb == nil {
		// When explicitly running standalone without Redis, allow local demo reads/writes only if Redis isn't configured.
		rlCfg.FailClosedRead = false
		rlCfg.FailClosedWrite = false
	}
	limiter := ratelimit.NewLimiter(rdb, rlCfg)
	gate := approval.NewGate(st, rdb, 5*time.Minute, os.Getenv("TOOLGATE_APPROVAL_WEBHOOK_URL"))
	gate.StartReaper(ctx, 15*time.Second)

	metrics := telemetry.NewMetrics()
	egress := vault.NewEgressGuard(*allowLoopback, false)
	san := sanitizer.New(sanitizer.DefaultMaxBytes)

	proxySrv := proxy.NewServer(st, verifier, polEngine, vlt, egress, limiter, gate, san, metrics)
	httpProxy := &http.Server{
		Addr:              *addr,
		Handler:           proxySrv.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if *controlAddr != "" {
		cp := proxy.NewControlPlane(st, polEngine, gate, metrics)
		httpCP := &http.Server{
			Addr:              *controlAddr,
			Handler:           cp.Routes(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("toolgate control-plane listening on %s", *controlAddr)
			if err := httpCP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("control-plane server error: %v", err)
			}
		}()
		defer func() {
			shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpCP.Shutdown(shCtx)
		}()
	}

	go func() {
		log.Printf("toolgate proxy listening on %s", *addr)
		if err := httpProxy.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("proxy server error: %v", err)
		}
	}()

	<-ctx.Done()
	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpProxy.Shutdown(shCtx)
}
