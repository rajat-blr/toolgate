SHELL := /bin/zsh
COMPOSE := docker compose -f deploy/docker-compose.yml

.PHONY: up down logs migrate test test-race build demo redteam bench k8s-demo

up:
	$(COMPOSE) up -d --wait

down:
	$(COMPOSE) down -v

logs:
	$(COMPOSE) logs -f

migrate:
	@for f in migrations/*.sql; do \
		echo "Applying $$f..."; \
		$(COMPOSE) exec -T postgres psql -v ON_ERROR_STOP=1 -U toolgate_admin -d toolgate < "$$f"; \
	done

test:
	go test -v ./internal/... ./cmd/...

test-race:
	go test -race -count=1 ./internal/... ./cmd/...

build:
	mkdir -p bin
	go build -o bin/toolgate-proxy ./cmd/proxy
	go build -o bin/toolgate-controlplane ./cmd/controlplane
	go build -o bin/toolgate-cli ./cmd/toolgate-cli
	go build -o bin/mcp-postgres ./examples/mcp-postgres
	go build -o bin/mcp-comms ./examples/mcp-comms

demo: up migrate build
	./scripts/run-demo.sh

redteam:
	go run ./examples/redteam

bench:
	go run ./bench

k8s-demo:
	./scripts/k8s-demo.sh
