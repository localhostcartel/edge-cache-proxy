.PHONY: build test race vet bench certs docker-up docker-down

build:
	go build ./...

vet:
	go vet ./...

test:
	go test -count=1 ./...

race:
	go vet ./...
	go test -race -count=1 ./...

bench:
	./scripts/bench.sh

certs:
	./scripts/gen-dev-certs.sh

docker-up:
	docker compose up --build

docker-down:
	docker compose down
