FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/toolgate-proxy ./cmd/proxy && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/toolgate-controlplane ./cmd/controlplane && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/toolgate-cli ./cmd/toolgate-cli

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/toolgate-proxy /usr/local/bin/toolgate-proxy
COPY --from=builder /out/toolgate-controlplane /usr/local/bin/toolgate-controlplane
COPY --from=builder /out/toolgate-cli /usr/local/bin/toolgate-cli
USER 65532:65532
EXPOSE 8080 8081
ENTRYPOINT ["/usr/local/bin/toolgate-proxy"]
