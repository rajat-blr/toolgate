package mcp

import (
	"encoding/json"
	"fmt"
)

const JSONRPCVersion = "2.0"

// Deterministic ToolGate JSON-RPC 2.0 application error codes.
const (
	CodeParseError       = -32700
	CodeInvalidRequest   = -32600
	CodeMethodNotFound   = -32601
	CodeInvalidParams    = -32602
	CodeInternalError    = -32603
	CodePolicyDenied     = -32001
	CodeApprovalRequired = -32002
	CodeManifestDrift    = -32003
	CodeRateLimited      = -32004
	CodeSchemaInvalid    = -32005
	CodeEgressBlocked    = -32006
)

// Request represents an incoming MCP JSON-RPC 2.0 request.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response represents an MCP JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// ToolDefinition matches the MCP tools/list tool entry shape.
type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// ToolsListResult is the MCP result payload for tools/list.
type ToolsListResult struct {
	Tools []ToolDefinition `json:"tools"`
}

// ToolsCallParams is the MCP params payload for tools/call.
type ToolsCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// ToolContent represents a single content block returned by tools/call.
type ToolContent struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// ToolsCallResult is the MCP result payload for tools/call.
type ToolsCallResult struct {
	Content []ToolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// ParseRequest decodes and validates a JSON-RPC 2.0 MCP request envelope.
func ParseRequest(raw []byte) (*Request, *RPCError) {
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, NewRPCError(CodeParseError, "invalid JSON-RPC payload", map[string]any{"detail": err.Error()})
	}
	if req.JSONRPC != JSONRPCVersion {
		return nil, NewRPCError(CodeInvalidRequest, "jsonrpc field must be \"2.0\"", nil)
	}
	if req.Method == "" {
		return nil, NewRPCError(CodeInvalidRequest, "method is required", nil)
	}
	return &req, nil
}

// ParseToolsCallParams decodes params for a tools/call request.
func ParseToolsCallParams(raw json.RawMessage) (*ToolsCallParams, *RPCError) {
	if len(raw) == 0 {
		return nil, NewRPCError(CodeInvalidParams, "tools/call requires params", nil)
	}
	var p ToolsCallParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, NewRPCError(CodeInvalidParams, "invalid tools/call params", map[string]any{"detail": err.Error()})
	}
	if p.Name == "" {
		return nil, NewRPCError(CodeInvalidParams, "tools/call requires tool name", nil)
	}
	if len(p.Arguments) == 0 || string(p.Arguments) == "null" {
		p.Arguments = json.RawMessage(`{}`)
	}
	return &p, nil
}

// NewRPCError constructs a structured JSON-RPC error with optional metadata.
func NewRPCError(code int, message string, data any) *RPCError {
	e := &RPCError{
		Code:    code,
		Message: message,
	}
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			e.Data = b
		}
	}
	return e
}

// NewErrorResponse constructs a JSON-RPC 2.0 error response preserving the caller ID.
func NewErrorResponse(id json.RawMessage, err *RPCError) Response {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error:   err,
	}
}

// NewResultResponse constructs a JSON-RPC 2.0 success response preserving the caller ID.
func NewResultResponse(id json.RawMessage, result any) (Response, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return Response{}, fmt.Errorf("marshal result: %w", err)
	}
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Result:  raw,
	}, nil
}
