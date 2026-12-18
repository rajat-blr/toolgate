package mcp

import (
	"encoding/json"
	"testing"
)

func TestParseRequestValid(t *testing.T) {
	raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_readonly","arguments":{"sql":"SELECT 1"}}}`)
	req, rpcErr := ParseRequest(raw)
	if rpcErr != nil {
		t.Fatalf("unexpected error: %+v", rpcErr)
	}
	if req.Method != "tools/call" {
		t.Fatalf("expected tools/call, got %q", req.Method)
	}
	params, pErr := ParseToolsCallParams(req.Params)
	if pErr != nil {
		t.Fatalf("unexpected params error: %+v", pErr)
	}
	if params.Name != "query_readonly" {
		t.Fatalf("expected query_readonly, got %q", params.Name)
	}
}

func TestParseRequestInvalidVersion(t *testing.T) {
	raw := []byte(`{"jsonrpc":"1.0","id":1,"method":"tools/list"}`)
	_, rpcErr := ParseRequest(raw)
	if rpcErr == nil || rpcErr.Code != CodeInvalidRequest {
		t.Fatalf("expected CodeInvalidRequest, got %+v", rpcErr)
	}
}

func TestParseToolsCallParamsDefaultEmptyArgs(t *testing.T) {
	params, rpcErr := ParseToolsCallParams(json.RawMessage(`{"name":"list_channels"}`))
	if rpcErr != nil {
		t.Fatalf("unexpected error: %+v", rpcErr)
	}
	if string(params.Arguments) != `{}` {
		t.Fatalf("expected empty object args, got %s", string(params.Arguments))
	}
}

func TestErrorResponseDeterministicCodes(t *testing.T) {
	resp := NewErrorResponse(json.RawMessage(`"req-1"`), NewRPCError(CodePolicyDenied, "blocked by policy", map[string]any{"policy": "deny-writes"}))
	if resp.JSONRPC != JSONRPCVersion {
		t.Fatalf("unexpected version %q", resp.JSONRPC)
	}
	if resp.Error == nil || resp.Error.Code != CodePolicyDenied {
		t.Fatalf("expected CodePolicyDenied, got %+v", resp.Error)
	}
	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var roundTrip Response
	if err := json.Unmarshal(b, &roundTrip); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if string(roundTrip.ID) != `"req-1"` || roundTrip.Error.Code != CodePolicyDenied {
		t.Fatalf("round-trip mismatch: %+v", roundTrip)
	}
}
