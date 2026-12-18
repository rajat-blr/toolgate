#!/usr/bin/env zsh
set -euo pipefail

export TOOLGATE_DATABASE_URL="${TOOLGATE_DATABASE_URL:-postgres://toolgate_app:toolgate_app_dev@127.0.0.1:5432/toolgate?sslmode=disable}"
export TOOLGATE_REDIS_ADDR="${TOOLGATE_REDIS_ADDR:-127.0.0.1:6379}"
export TOOLGATE_JWT_SECRET="${TOOLGATE_JWT_SECRET:-toolgate-dev-jwt-secret-change-me}"
export TOOLGATE_MASTER_KEK="${TOOLGATE_MASTER_KEK:-toolgate-dev-master-kek-32-bytes}"

cleanup() {
  echo "\nStopping ToolGate demo processes..."
  kill ${PG_PID:-} ${COMMS_PID:-} ${PROXY_PID:-} 2>/dev/null || true
}
trap cleanup EXIT INT TERM

./bin/mcp-postgres -addr :9101 &
PG_PID=$!
./bin/mcp-comms -addr :9102 &
COMMS_PID=$!

./bin/toolgate-proxy \
  -addr :8080 \
  -control-addr :8081 \
  -dsn "$TOOLGATE_DATABASE_URL" \
  -redis "$TOOLGATE_REDIS_ADDR" \
  -seed-demo=true \
  -allow-loopback=true &
PROXY_PID=$!

sleep 1

ACME_JWT=$(./bin/toolgate-cli mint-jwt --secret "$TOOLGATE_JWT_SECRET" --tenant 11111111-1111-1111-1111-111111111111 --agent agent-acme --role analyst)

echo ""
echo "ToolGate demo running:"
echo "  MCP Proxy:      http://127.0.0.1:8080/mcp/{mcp-postgres|mcp-comms}"
echo "  Control Plane:  http://127.0.0.1:8081"
echo "  Prometheus:     http://127.0.0.1:8080/metrics"
echo "  Operator UI:    cd web && npm run dev  (http://127.0.0.1:5173)"
echo ""
echo "Sample Acme JWT:"
echo "  $ACME_JWT"
echo ""
echo "Try a read call:"
echo "  curl -sS -X POST http://127.0.0.1:8080/mcp/mcp-postgres \\"
echo "    -H \"Authorization: Bearer $ACME_JWT\" \\"
echo "    -H \"Content-Type: application/json\" \\"
echo "    -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"query_readonly\",\"arguments\":{\"sql\":\"SELECT 1\"}}}'"
echo ""
echo "Press Ctrl+C to stop."
wait $PROXY_PID
