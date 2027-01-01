# Repository guidance

- Read [README.md](README.md), [docs/architecture.md](docs/architecture.md), and the relevant existing files before editing; follow `go-style` and `~/.agents/CODING.md`.
- This module forks Go's `net/http` (`.stdlib-version`, `internal/cmd/syncstdlib`). Without a `Profile`, behavior matches the standard library; keep browser-profile additions cleanly isolated in fphttp-owned files.
- Verify TLS ClientHello bytes, HTTP/2 frames, and header order empirically against `https://h1.tls.but.sh/api/network` and `https://h2.tls.but.sh/api/network` (or via `go run ./internal/cmd/observe`) rather than guessing.
- After catalog or source changes, run `go generate ./internal/catalog`, `go run ./internal/cmd/verifyprofiles`, `go run ./internal/cmd/checksource`, `go vet ./...`, and `go build ./...`.
- Never add, write, run, propose, or plan tests unless the user explicitly asks. Formatting and static analysis (`go run ./internal/cmd/checksource`, `go vet ./...`, `go build ./...`) are separate checks.
- **Documentation**: Keep engineering docs flat in `README.md`, `AGENTS.md`, and `docs/architecture.md`. Update existing canonical docs in place (or add concise comments beside the code); never add nested `docs/` subdirectories, `plans/` archives, dated roadmaps, or sub-directory `README.md` files. Track cross-project work, backlog, and pending approvals in `~/Documents/agent-work/ROADMAP.md` and keep at most one living `ledger.md` per active `~/Documents/agent-work/<task>/` folder.
