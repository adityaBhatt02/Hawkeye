# Hawkeye — Build Progress

## Overall Status: IN PROGRESS

## Completed Missions
- Mission 1: Foundation

## Current Build State
- `go build ./...` completes with zero errors/warnings.
- go build status: SUCCESS
- Last git commit: init scaffold

## Decisions Made
- `backend/db/migrate.go` ignores the `CREATE DATABASE` statement during migration because PostgreSQL doesn't support creating a database within a transaction block natively from standard query interface if already connected to it, and we connect to `hawkeye` DB directly.
- Mapped Docker's PostgreSQL to host port `5433` instead of `5432` in `docker-compose.yml` because the host machine already has a native PostgreSQL instance running on port `5432` which fails password authentication for the configured credentials.

## Known Gotchas
- The PostgreSQL connection string must use port `5433` when running `main.go` locally outside docker due to the port mapping decision above (`export DATABASE_URL=postgres://postgres:password@localhost:5433/hawkeye?sslmode=disable`).

## What's Next
Mission 2