package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/rajat-blr/toolgate/internal/mcp"
)

type commsServer struct {
	validTokens map[string]string
}

func (s *commsServer) tools() []mcp.ToolDefinition {
	return []mcp.ToolDefinition{
		{
			Name:        "list_channels",
			Description: "List Slack channels visible to the tenant workspace.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		{
			Name:        "send_slack",
			Description: "Post a message to a Slack channel.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"channel":{"type":"string","minLength":1},"text":{"type":"string","minLength":1}},"required":["channel","text"],"additionalProperties":false}`),
		},
		{
			Name:        "send_email",
			Description: "Send an external email on behalf of the tenant.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"to":{"type":"string","minLength":3},"subject":{"type":"string"},"body":{"type":"string"}},"required":["to","subject","body"],"additionalProperties":false}`),
		},
	}
}

func (s *commsServer) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	tenantLabel, ok := s.validTokens[tok]
	if !ok {
		http.Error(w, `{"error":"upstream unauthorized"}`, http.StatusUnauthorized)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	req, rpcErr := mcp.ParseRequest(body)
	if rpcErr != nil {
		writeJSON(w, mcp.NewErrorResponse(nil, rpcErr))
		return
	}

	switch req.Method {
	case "initialize":
		resp, _ := mcp.NewResultResponse(req.ID, map[string]any{
			"protocolVersion": "2025-03-26",
			"serverInfo":      map[string]string{"name": "mcp-comms", "version": "1.0.0"},
			"capabilities":    map[string]any{"tools": map[string]any{}},
		})
		writeJSON(w, resp)
	case "tools/list":
		resp, _ := mcp.NewResultResponse(req.ID, mcp.ToolsListResult{Tools: s.tools()})
		writeJSON(w, resp)
	case "tools/call":
		params, pErr := mcp.ParseToolsCallParams(req.Params)
		if pErr != nil {
			writeJSON(w, mcp.NewErrorResponse(req.ID, pErr))
			return
		}
		var args map[string]any
		_ = json.Unmarshal(params.Arguments, &args)
		var text string
		switch params.Name {
		case "list_channels":
			text = fmt.Sprintf(`{"tenant":%q,"channels":["#general","#incidents","#ops"]}`, tenantLabel)
		case "send_slack":
			text = fmt.Sprintf(`{"tenant":%q,"channel":%q,"sent":true}`, tenantLabel, args["channel"])
		case "send_email":
			text = fmt.Sprintf(`{"tenant":%q,"to":%q,"queued":true}`, tenantLabel, args["to"])
		default:
			resp, _ := mcp.NewResultResponse(req.ID, mcp.ToolsCallResult{
				IsError: true,
				Content: []mcp.ToolContent{{Type: "text", Text: "unknown tool: " + params.Name}},
			})
			writeJSON(w, resp)
			return
		}
		resp, _ := mcp.NewResultResponse(req.ID, mcp.ToolsCallResult{
			Content: []mcp.ToolContent{{Type: "text", Text: text}},
		})
		writeJSON(w, resp)
	default:
		writeJSON(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeMethodNotFound, "unsupported method", nil)))
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	addr := flag.String("addr", ":9102", "listen address")
	flag.Parse()
	if envAddr := os.Getenv("MCP_COMMS_ADDR"); envAddr != "" {
		*addr = envAddr
	}
	s := &commsServer{
		validTokens: map[string]string{
			"upstream-comms-token-acme":   "acme",
			"upstream-comms-token-globex": "globex",
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.handleMCP)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	log.Printf("mcp-comms listening on %s", *addr)
	if err := http.ListenAndServe(*addr, mux); err != nil {
		log.Fatal(err)
	}
}
