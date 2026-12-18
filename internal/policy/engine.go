package policy

import (
	"errors"
	"fmt"
	"sort"
	"sync/atomic"

	"cel.dev/cel-go/cel"
	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/store"
)

const (
	EffectAllow           = "ALLOW"
	EffectDeny            = "DENY"
	EffectRequireApproval = "REQUIRE_APPROVAL"
)

// EvalInput contains all typed variables exposed to CEL policy expressions.
type EvalInput struct {
	Tenant    string
	Agent     string
	Role      string
	Server    string
	Tool      string
	ToolClass string
	Args      map[string]any
}

// Decision is the deterministic output of policy evaluation.
type Decision struct {
	Effect     string
	PolicyName string
	Reason     string
}

type compiledPolicy struct {
	id         uuid.UUID
	name       string
	priority   int
	effect     string
	expression string
	program    cel.Program
}

type snapshot struct {
	byTenant map[uuid.UUID][]compiledPolicy
}

// Engine compiles and evaluates per-tenant CEL policies using atomic lock-free snapshot swaps.
type Engine struct {
	env  *cel.Env
	snap atomic.Pointer[snapshot]
}

// NewEngine creates a CEL policy engine with a fixed, typed variable environment.
func NewEngine() (*Engine, error) {
	env, err := cel.NewEnv(
		cel.Variable("tenant", cel.StringType),
		cel.Variable("agent", cel.StringType),
		cel.Variable("role", cel.StringType),
		cel.Variable("server", cel.StringType),
		cel.Variable("tool", cel.StringType),
		cel.Variable("tool_class", cel.StringType),
		cel.Variable("args", cel.MapType(cel.StringType, cel.DynType)),
	)
	if err != nil {
		return nil, fmt.Errorf("create cel env: %w", err)
	}
	e := &Engine{env: env}
	e.snap.Store(&snapshot{byTenant: make(map[uuid.UUID][]compiledPolicy)})
	return e, nil
}

// ValidateExpression compiles a single CEL expression and verifies it returns bool.
func (e *Engine) ValidateExpression(expr string) error {
	_, err := e.compileProgram(expr)
	return err
}

func (e *Engine) compileProgram(expr string) (cel.Program, error) {
	if expr == "" {
		return nil, errors.New("empty cel expression")
	}
	ast, iss := e.env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, fmt.Errorf("compile cel %q: %w", expr, iss.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("cel expression %q must return bool, got %v", expr, ast.OutputType())
	}
	prg, err := e.env.Program(ast)
	if err != nil {
		return nil, fmt.Errorf("build cel program %q: %w", expr, err)
	}
	return prg, nil
}

// Reload compiles all enabled policies across all tenants first, then atomically swaps the snapshot.
// If any policy fails compilation, the previous good snapshot remains active.
func (e *Engine) Reload(policiesByTenant map[uuid.UUID][]store.Policy) error {
	next := &snapshot{
		byTenant: make(map[uuid.UUID][]compiledPolicy, len(policiesByTenant)),
	}
	for tid, list := range policiesByTenant {
		sorted := make([]store.Policy, len(list))
		copy(sorted, list)
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Priority != sorted[j].Priority {
				return sorted[i].Priority < sorted[j].Priority
			}
			return sorted[i].Name < sorted[j].Name
		})

		compiled := make([]compiledPolicy, 0, len(sorted))
		for _, p := range sorted {
			if !p.Enabled {
				continue
			}
			if p.Effect != EffectAllow && p.Effect != EffectDeny && p.Effect != EffectRequireApproval {
				return fmt.Errorf("policy %q has invalid effect %q", p.Name, p.Effect)
			}
			prg, err := e.compileProgram(p.CELExpression)
			if err != nil {
				return fmt.Errorf("policy %q: %w", p.Name, err)
			}
			compiled = append(compiled, compiledPolicy{
				id:         p.ID,
				name:       p.Name,
				priority:   p.Priority,
				effect:     p.Effect,
				expression: p.CELExpression,
				program:    prg,
			})
		}
		next.byTenant[tid] = compiled
	}
	e.snap.Store(next)
	return nil
}

// Evaluate checks compiled policies in ascending priority order and fails closed on errors or no match.
func (e *Engine) Evaluate(tenantID uuid.UUID, in EvalInput) Decision {
	s := e.snap.Load()
	if s == nil {
		return Decision{Effect: EffectDeny, Reason: "policy snapshot not initialized (fail-closed)"}
	}
	rules := s.byTenant[tenantID]
	if len(rules) == 0 {
		return Decision{Effect: EffectDeny, Reason: "no policies configured for tenant (default deny)"}
	}

	argsMap := in.Args
	if argsMap == nil {
		argsMap = map[string]any{}
	}
	vars := map[string]any{
		"tenant":     in.Tenant,
		"agent":      in.Agent,
		"role":       in.Role,
		"server":     in.Server,
		"tool":       in.Tool,
		"tool_class": in.ToolClass,
		"args":       argsMap,
	}

	for _, rule := range rules {
		out, _, err := rule.program.Eval(vars)
		if err != nil {
			// Fail closed on any runtime CEL error (e.g. missing key access without guard).
			return Decision{
				Effect:     EffectDeny,
				PolicyName: rule.name,
				Reason:     fmt.Sprintf("policy evaluation error (fail-closed): %v", err),
			}
		}
		matched, ok := out.Value().(bool)
		if !ok {
			return Decision{
				Effect:     EffectDeny,
				PolicyName: rule.name,
				Reason:     "policy returned non-boolean value (fail-closed)",
			}
		}
		if matched {
			return Decision{
				Effect:     rule.effect,
				PolicyName: rule.name,
				Reason:     fmt.Sprintf("matched policy %q (%s)", rule.name, rule.effect),
			}
		}
	}

	return Decision{Effect: EffectDeny, Reason: "no matching allow policy (default deny)"}
}
