# Hawkeye — Build Progress

## Overall Status: IN PROGRESS

## Completed Missions
- Mission 1: Foundation
- Mission 2: AWS ECS Collector + Normalizer + API Endpoint

## Current Build State
- `go build ./...` completes with zero errors/warnings.
- go build status: SUCCESS

## Decisions Made
- `backend/db/migrate.go` ignores the `CREATE DATABASE` statement during migration.
- Mapped Docker's PostgreSQL to host port `5433` instead of `5432` in `docker-compose.yml`.

## Known Gotchas
- The PostgreSQL connection string must use port `5433` when running `main.go` locally outside docker.
- AWS API limit on `DescribeServices` forces us to batch service ARNs into chunks of 10.
- `NativeID` mapping logic (`TaskDefinitionARN + "/" + ContainerName`) accurately handles upserts but means distinct services sharing identical task definition versions will map to the same asset record, preventing duplication.
- PostgreSQL container has SSL disabled. Must append `?sslmode=disable` to all `DATABASE_URL` values.
- Port 8080 in use on host. All ports changed to 9233.

## API Status
- All API calls now use port 9233

## AWS Assets Found
- 7 containers found from ECS via the API.
- 6 unique assets stored in PostgreSQL due to exact `NativeID` match mapping.

## Current State of Tables
- `assets`: 6 rows populated from AWS ECS collection.
- `findings`: 0 rows
- `runtime_alerts`: 0 rows

## What's Next
Mission 3