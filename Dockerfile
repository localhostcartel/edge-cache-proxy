# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/edgeproxy ./cmd/edgeproxy && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mockorigin ./cmd/mockorigin

FROM gcr.io/distroless/static-debian12:nonroot AS mockorigin
COPY --from=builder /out/mockorigin /usr/local/bin/mockorigin
EXPOSE 9001
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/mockorigin"]

FROM gcr.io/distroless/static-debian12:nonroot AS edgeproxy
COPY --from=builder /out/edgeproxy /usr/local/bin/edgeproxy
COPY configs/edgeproxy.yaml /etc/edgeproxy/edgeproxy.yaml
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/edgeproxy", "-config", "/etc/edgeproxy/edgeproxy.yaml"]
