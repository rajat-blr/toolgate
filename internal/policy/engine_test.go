package policy

import (
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/store"
)

func TestEnginePriorityApprovalAndAtomicReload(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	tid := uuid.New()

	initial := map[uuid.UUID][]store.Policy{
		tid: {
			{
				ID:            uuid.New(),
				Name:          "deny-drop-table",
				Priority:      10,
				Effect:        EffectDeny,
				CELExpression: `tool == "query_readonly" && has(args.sql) && (string(args.sql).matches("(?i).*\\b(drop|delete|alter|truncate)\\b.*"))`,
				Enabled:       true,
			},
			{
				ID:            uuid.New(),
				Name:          "allow-readonly",
				Priority:      20,
				Effect:        EffectAllow,
				CELExpression: `tool_class == "read"`,
				Enabled:       true,
			},
			{
				ID:            uuid.New(),
				Name:          "approve-writes",
				Priority:      30,
				Effect:        EffectRequireApproval,
				CELExpression: `tool_class == "write"`,
				Enabled:       true,
			},
		},
	}

	if err := eng.Reload(initial); err != nil {
		t.Fatalf("reload initial: %v", err)
	}

	// Normal SELECT allowed.
	d := eng.Evaluate(tid, EvalInput{
		Tenant: tid.String(), Agent: "a1", Role: "analyst", Server: "mcp-postgres",
		Tool: "query_readonly", ToolClass: "read", Args: map[string]any{"sql": "SELECT count(*) FROM orders"},
	})
	if d.Effect != EffectAllow || d.PolicyName != "allow-readonly" {
		t.Fatalf("expected ALLOW, got %+v", d)
	}

	// Destructive SQL blocked by higher-priority DENY rule.
	d = eng.Evaluate(tid, EvalInput{
		Tenant: tid.String(), Agent: "a1", Role: "analyst", Server: "mcp-postgres",
		Tool: "query_readonly", ToolClass: "read", Args: map[string]any{"sql": "DROP TABLE users;"},
	})
	if d.Effect != EffectDeny || d.PolicyName != "deny-drop-table" {
		t.Fatalf("expected DENY for DROP TABLE, got %+v", d)
	}

	// Write tool requires human approval.
	d = eng.Evaluate(tid, EvalInput{
		Tenant: tid.String(), Agent: "a1", Role: "analyst", Server: "mcp-postgres",
		Tool: "execute_write", ToolClass: "write", Args: map[string]any{"sql": "UPDATE orders SET status='done'"},
	})
	if d.Effect != EffectRequireApproval {
		t.Fatalf("expected REQUIRE_APPROVAL, got %+v", d)
	}

	// Broken reload must fail and preserve previous snapshot.
	bad := map[uuid.UUID][]store.Policy{
		tid: {
			{ID: uuid.New(), Name: "broken", Priority: 1, Effect: EffectAllow, CELExpression: `tool == ((((`, Enabled: true},
		},
	}
	if err := eng.Reload(bad); err == nil {
		t.Fatal("expected invalid CEL reload to fail")
	}
	// Previous snapshot still works!
	d = eng.Evaluate(tid, EvalInput{
		Tenant: tid.String(), Agent: "a1", Role: "analyst", Server: "mcp-postgres",
		Tool: "query_readonly", ToolClass: "read", Args: map[string]any{"sql": "SELECT 1"},
	})
	if d.Effect != EffectAllow {
		t.Fatalf("expected previous snapshot to remain active after failed reload, got %+v", d)
	}
}

func TestEngineFailClosedOnRuntimeErrorAndConcurrentReload(t *testing.T) {
	eng, _ := NewEngine()
	tid := uuid.New()

	// Accessing args.missing_key without has() causes runtime CEL error -> must fail closed (DENY).
	_ = eng.Reload(map[uuid.UUID][]store.Policy{
		tid: {
			{ID: uuid.New(), Name: "unsafe-access", Priority: 1, Effect: EffectAllow, CELExpression: `args.missing_key == "ok"`, Enabled: true},
		},
	})
	d := eng.Evaluate(tid, EvalInput{Tenant: tid.String(), Tool: "x", ToolClass: "read", Args: map[string]any{}})
	if d.Effect != EffectDeny {
		t.Fatalf("expected fail-closed DENY on runtime CEL error, got %+v", d)
	}

	// Race-test concurrent reads and atomic snapshot swaps.
	good := map[uuid.UUID][]store.Policy{
		tid: {{ID: uuid.New(), Name: "allow-read", Priority: 1, Effect: EffectAllow, CELExpression: `tool_class == "read"`, Enabled: true}},
	}
	_ = eng.Reload(good)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				res := eng.Evaluate(tid, EvalInput{ToolClass: "read"})
				if res.Effect != EffectAllow {
					t.Errorf("expected ALLOW, got %+v", res)
				}
			}
		}()
	}
	for i := 0; i < 20; i++ {
		_ = eng.Reload(good)
	}
	wg.Wait()
}
