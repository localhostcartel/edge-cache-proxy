# Contributing

Contributions, bug reports, and performance improvements are welcome.

## Development Workflow

1. Fork and create a feature branch from `main`.
2. Ensure all packages pass verification and race-detector tests before opening a pull request:
   ```bash
   go vet ./...
   go test -race -count=1 ./...
   go build ./...
   ```
3. Keep packages decoupled behind small Go interfaces so components remain unit-testable without live network sockets.
4. **Never commit secrets, private keys, or `.env` files.** Use placeholder values in `.env.example` and ephemeral test-only values in unit tests.
