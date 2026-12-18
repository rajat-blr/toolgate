package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rajat-blr/toolgate/internal/audit"
	"github.com/rajat-blr/toolgate/internal/auth"
	"github.com/rajat-blr/toolgate/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "verify-audit":
		runVerifyAudit(os.Args[2:])
	case "mint-jwt":
		runMintJWT(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: toolgate-cli <verify-audit|mint-jwt> [flags]")
}

func runVerifyAudit(args []string) {
	fs := flag.NewFlagSet("verify-audit", flag.ExitOnError)
	dsn := fs.String("dsn", os.Getenv("TOOLGATE_DATABASE_URL"), "PostgreSQL DSN")
	tenantStr := fs.String("tenant", "", "Tenant UUID")
	_ = fs.Parse(args)

	if *dsn == "" || *tenantStr == "" {
		fmt.Fprintln(os.Stderr, "error: --dsn (or TOOLGATE_DATABASE_URL) and --tenant are required")
		os.Exit(2)
	}
	tid, err := uuid.Parse(*tenantStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid tenant UUID: %v\n", err)
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, *dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: connect postgres: %v\n", err)
		os.Exit(1)
	}
	defer pool.Close()

	st := store.NewPostgresStore(pool)
	chain, err := st.ListAuditChain(ctx, tid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read audit chain: %v\n", err)
		os.Exit(1)
	}

	res := audit.VerifyChain(chain)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	if !res.Valid {
		os.Exit(1)
	}
}

func runMintJWT(args []string) {
	fs := flag.NewFlagSet("mint-jwt", flag.ExitOnError)
	secret := fs.String("secret", os.Getenv("TOOLGATE_JWT_SECRET"), "HS256 signing secret")
	issuer := fs.String("issuer", "toolgate", "JWT issuer")
	tenantStr := fs.String("tenant", "", "Tenant UUID")
	agent := fs.String("agent", "agent-demo", "Agent ID")
	role := fs.String("role", "analyst", "Agent role")
	session := fs.String("session", "sess-demo", "Session ID")
	ttl := fs.Duration("ttl", 24*time.Hour, "Token TTL")
	_ = fs.Parse(args)

	if *secret == "" || *tenantStr == "" {
		fmt.Fprintln(os.Stderr, "error: --secret (or TOOLGATE_JWT_SECRET) and --tenant are required")
		os.Exit(2)
	}
	tid, err := uuid.Parse(*tenantStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid tenant UUID: %v\n", err)
		os.Exit(2)
	}
	tok, err := auth.MintHMACToken([]byte(*secret), *issuer, auth.Identity{
		TenantID:  tid,
		AgentID:   *agent,
		Role:      *role,
		SessionID: *session,
	}, *ttl)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: mint jwt: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(tok)
}
