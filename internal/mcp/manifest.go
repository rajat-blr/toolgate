package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// CanonicalJSON normalizes arbitrary JSON into deterministic compact JSON with sorted object keys.
func CanonicalJSON(raw json.RawMessage) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte(`{}`), nil
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
	}
	// encoding/json sorts map keys lexicographically on Marshal.
	out, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical json: %w", err)
	}
	return out, nil
}

// ComputeManifestHash computes a deterministic SHA-256 fingerprint over tool name, description, and inputSchema.
func ComputeManifestHash(tool ToolDefinition) (string, error) {
	canonSchema, err := CanonicalJSON(tool.InputSchema)
	if err != nil {
		return "", fmt.Errorf("canonicalize inputSchema: %w", err)
	}
	payload := struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"inputSchema"`
	}{
		Name:        tool.Name,
		Description: tool.Description,
		InputSchema: canonSchema,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SchemaValidator compiles and caches pinned JSON Schemas keyed by schema hash.
type SchemaValidator struct {
	mu    sync.RWMutex
	cache map[string]*jsonschema.Schema
}

func NewSchemaValidator() *SchemaValidator {
	return &SchemaValidator{
		cache: make(map[string]*jsonschema.Schema),
	}
}

// Validate checks rawArgs against pinnedSchema, failing closed on invalid schemas or arguments.
func (v *SchemaValidator) Validate(pinnedSchema json.RawMessage, rawArgs json.RawMessage) error {
	canonSchema, err := CanonicalJSON(pinnedSchema)
	if err != nil {
		return fmt.Errorf("invalid pinned schema: %w", err)
	}
	keySum := sha256.Sum256(canonSchema)
	key := hex.EncodeToString(keySum[:])

	v.mu.RLock()
	compiled, ok := v.cache[key]
	v.mu.RUnlock()

	if !ok {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(canonSchema))
		if err != nil {
			return fmt.Errorf("unmarshal pinned schema: %w", err)
		}
		compiler := jsonschema.NewCompiler()
		resName := fmt.Sprintf("mem://toolgate/%s.json", key)
		if err := compiler.AddResource(resName, doc); err != nil {
			return fmt.Errorf("add schema resource: %w", err)
		}
		compiled, err = compiler.Compile(resName)
		if err != nil {
			return fmt.Errorf("compile pinned schema: %w", err)
		}
		v.mu.Lock()
		v.cache[key] = compiled
		v.mu.Unlock()
	}

	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	argDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(rawArgs))
	if err != nil {
		return fmt.Errorf("invalid JSON arguments: %w", err)
	}
	if err := compiled.Validate(argDoc); err != nil {
		return fmt.Errorf("schema validation failed: %w", err)
	}
	return nil
}
