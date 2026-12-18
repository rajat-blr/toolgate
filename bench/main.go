package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/rajat-blr/toolgate/internal/approval"
	"github.com/rajat-blr/toolgate/internal/auth"
	"github.com/rajat-blr/toolgate/internal/demo"
	"github.com/rajat-blr/toolgate/internal/mcp"
	"github.com/rajat-blr/toolgate/internal/policy"
	"github.com/rajat-blr/toolgate/internal/proxy"
	"github.com/rajat-blr/toolgate/internal/ratelimit"
	"github.com/rajat-blr/toolgate/internal/sanitizer"
	"github.com/rajat-blr/toolgate/internal/store"
	"github.com/rajat-blr/toolgate/internal/telemetry"
	"github.com/rajat-blr/toolgate/internal/vault"
	"github.com/redis/go-redis/v9"
)

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}

func runLoad(client *http.Client, targetURL string, bearers []string, concurrency, totalReqs int) ([]time.Duration, int64, time.Duration) {
	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_readonly","arguments":{"sql":"SELECT id, status FROM orders LIMIT 5"}}}`)
	latencies := make([]time.Duration, totalReqs)
	var errCount atomic.Int64
	var idx atomic.Int64

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		bearer := bearers[w%len(bearers)]
		wg.Add(1)
		go func(tok string) {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= totalReqs {
					return
				}
				t0 := time.Now()
				req, _ := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(payload))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+tok)
				resp, err := client.Do(req)
				if err != nil {
					errCount.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCount.Add(1)
					continue
				}
				latencies[i] = time.Since(t0)
			}
		}(bearer)
	}
	wg.Wait()
	elapsed := time.Since(start)
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	return latencies, errCount.Load(), elapsed
}

func main() {
	concurrency := flag.Int("concurrency", 100, "concurrent simulated agents")
	totalReqs := flag.Int("requests", 2000, "total requests per run")
	flag.Parse()

	ctx := context.Background()
	mr, err := miniredis.Run()
	if err != nil {
		panic(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), PoolSize: *concurrency + 20})
	defer rdb.Close()

	// Fast mock upstream MCP server.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"rows\":[{\"id\":1,\"status\":\"ok\"}]}"}]}}`))
	}))
	defer upstream.Close()

	st := store.NewMemoryStore()
	jwtSecret := []byte("bench-signing-secret-at-least-32-bytes")
	verifier, _ := auth.NewHMACVerifier(jwtSecret, "toolgate")
	polEng, _ := policy.NewEngine()
	kek := sha256.Sum256([]byte("bench-kek"))
	vlt, _ := vault.NewVault(kek[:], 1)

	if err := demo.Seed(ctx, st, vlt, polEng, demo.SeedConfig{
		PostgresMCPURL: upstream.URL,
		CommsMCPURL:    upstream.URL,
	}); err != nil {
		panic(err)
	}

	rlCfg := ratelimit.Config{
		ReadLimit:       100000,
		WriteLimit:      100000,
		Window:          time.Minute,
		FailClosedRead:  true,
		FailClosedWrite: true,
	}
	limiter := ratelimit.NewLimiter(rdb, rlCfg)
	gate := approval.NewGate(st, rdb, 5*time.Minute, "")
	metrics := telemetry.NewMetrics()
	egress := vault.NewEgressGuard(true, false)
	san := sanitizer.New(sanitizer.DefaultMaxBytes)

	proxyHTTP := httptest.NewServer(proxy.NewServer(st, verifier, polEng, vlt, egress, limiter, gate, san, metrics).Routes())
	defer proxyHTTP.Close()

	agentTokens := make([]string, *concurrency)
	for i := 0; i < *concurrency; i++ {
		tok, _ := auth.MintHMACToken(jwtSecret, "toolgate", auth.Identity{
			TenantID: demo.TenantAcmeID, AgentID: fmt.Sprintf("bench-agent-%d", i), Role: "analyst", SessionID: "bench",
		}, time.Hour)
		agentTokens[i] = tok
	}
	jwtTok := agentTokens[0]

	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        *concurrency * 2,
			MaxIdleConnsPerHost: *concurrency * 2,
		},
		Timeout: 10 * time.Second,
	}

	// Warmup
	_, _, _ = runLoad(client, proxyHTTP.URL+"/mcp/mcp-postgres", agentTokens, 10, 50)

	// 1. Direct upstream baseline
	baseLat, baseErr, baseElapsed := runLoad(client, upstream.URL, []string{"upstream-pg-token-acme"}, *concurrency, *totalReqs)

	// 2. Full ToolGate proxy pipeline
	var memBefore, memAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&memBefore)
	proxyLat, proxyErr, proxyElapsed := runLoad(client, proxyHTTP.URL+"/mcp/mcp-postgres", agentTokens, *concurrency, *totalReqs)
	runtime.ReadMemStats(&memAfter)

	// 3. Per-stage micro-breakdown (1000 iterations)
	const stageIters = 1000
	jwtStart := time.Now()
	for i := 0; i < stageIters; i++ {
		_, _ = verifier.Verify(jwtTok)
	}
	jwtAvg := time.Since(jwtStart) / stageIters

	srv, _ := st.GetServerByName(ctx, demo.TenantAcmeID, "mcp-postgres")
	mf, _ := st.GetManifest(ctx, demo.TenantAcmeID, srv.ID, "query_readonly")
	sv := mcp.NewSchemaValidator()
	sampleArgs := json.RawMessage(`{"sql":"SELECT 1"}`)
	_ = sv.Validate(mf.InputSchemaJSON, sampleArgs) // prime schema cache
	schStart := time.Now()
	for i := 0; i < stageIters; i++ {
		_ = sv.Validate(mf.InputSchemaJSON, sampleArgs)
	}
	schAvg := time.Since(schStart) / stageIters

	polIn := policy.EvalInput{
		Tenant: demo.TenantAcmeID.String(), Agent: "bench-agent", Role: "analyst",
		Server: "mcp-postgres", Tool: "query_readonly", ToolClass: "read",
		Args: map[string]any{"sql": "SELECT 1"},
	}
	polStart := time.Now()
	for i := 0; i < stageIters; i++ {
		_ = polEng.Evaluate(demo.TenantAcmeID, polIn)
	}
	polAvg := time.Since(polStart) / stageIters

	cred, _ := st.GetCredential(ctx, demo.TenantAcmeID, srv.ID)
	vStart := time.Now()
	for i := 0; i < stageIters; i++ {
		_, _ = vlt.Decrypt(*cred)
	}
	vaultAvg := time.Since(vStart) / stageIters

	rlStart := time.Now()
	for i := 0; i < stageIters; i++ {
		_, _ = limiter.Allow(ctx, demo.TenantAcmeID, "stage-bench", "read")
	}
	rlAvg := time.Since(rlStart) / stageIters

	sanStart := time.Now()
	for i := 0; i < stageIters; i++ {
		_, _ = san.SanitizeText(`{"rows":[{"id":1,"status":"ok"}]}`)
	}
	sanAvg := time.Since(sanStart) / stageIters

	baseP50, baseP95, baseP99 := percentile(baseLat, 0.50), percentile(baseLat, 0.95), percentile(baseLat, 0.99)
	proxyP50, proxyP95, proxyP99 := percentile(proxyLat, 0.50), percentile(proxyLat, 0.95), percentile(proxyLat, 0.99)

	fmt.Printf("=== ToolGate Benchmark (%d concurrent agents, %d requests, %s/%s, %d CPUs) ===\n",
		*concurrency, *totalReqs, runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	fmt.Printf("Direct Upstream:  p50=%v  p95=%v  p99=%v  rps=%.1f  errors=%d\n",
		baseP50, baseP95, baseP99, float64(*totalReqs)/baseElapsed.Seconds(), baseErr)
	fmt.Printf("Through ToolGate: p50=%v  p95=%v  p99=%v  rps=%.1f  errors=%d\n",
		proxyP50, proxyP95, proxyP99, float64(*totalReqs)/proxyElapsed.Seconds(), proxyErr)
	fmt.Printf("Added Overhead:   p50=%v  p95=%v  p99=%v\n",
		proxyP50-baseP50, proxyP95-baseP95, proxyP99-baseP99)
	fmt.Printf("\nPer-Stage Mean Latency (%d iters):\n", stageIters)
	fmt.Printf("  JWT Verify:        %v\n", jwtAvg)
	fmt.Printf("  JSON Schema Check: %v\n", schAvg)
	fmt.Printf("  CEL Policy Eval:   %v\n", polAvg)
	fmt.Printf("  Vault Decrypt:     %v\n", vaultAvg)
	fmt.Printf("  Redis Lua Limit:   %v\n", rlAvg)
	fmt.Printf("  Response Sanitize: %v\n", sanAvg)
	fmt.Printf("\nRuntime Footprint: HeapAlloc=%.2f MB  Goroutines=%d\n",
		float64(memAfter.HeapAlloc)/(1024*1024), runtime.NumGoroutine())
}
