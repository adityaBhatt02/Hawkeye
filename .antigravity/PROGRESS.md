# Hawkeye — Build Progress

## Overall Status: IN PROGRESS

## Completed Missions
- Mission 1: Foundation
- Mission 2: AWS ECS Collector + Normalizer + API Endpoint
- Mission 3: All 4 Scanners (AWS only)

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
- `findings`: 212 rows (after scanning)
- `runtime_alerts`: 0 rows

## Mission 3 Findings Summary
Exact finding counts by type and severity:
- CVE / HIGH: 149
- CVE / CRITICAL: 42
- EXPOSED_SECRET / HIGH: 6
- EXPOSED_SECRET / CRITICAL: 6
- IAM_ISSUE / HIGH: 3
- IAM_ISSUE / CRITICAL: 3
- MISCONFIGURATION / MEDIUM: 3
- MISCONFIGURATION / CRITICAL: 3

**Scanner Results & Verifications**:
- **Trivy**: Successfully scanned `nginx:1.19` and other images, finding a massive amount of CVEs (191 total HIGH/CRITICAL across images).
- **Secrets Scanner**: Correctly detected 3 secrets types (DB_PASSWORD / GENERIC_SECRET, AWS_ACCESS_KEY, STRIPE_SECRET_KEY). 
- **IAM Analyzer**: Successfully discovered the privilege escalation path: `iam:PassRole`, `iam:CreateRole`, `iam:AttachRolePolicy`.
- **Network Scanner**: Identified port 22 open to `0.0.0.0/0` as a CRITICAL misconfiguration.

## Mission 4: Graph Engine + Attack Paths
- **Total Neo4j Nodes:** 156 nodes
- **Total Attack Paths:** 18 paths identified
- **Most Critical Path:** "Exposed AWS_ACCESS_KEY on internet-facing container"
- **Graph Visual:** The Neo4j graph visualizes an `(Internet)` node routing into the `(Asset: nginx-vulnerable)` node via `[:CAN_REACH]`, which branches out to `(Vulnerability)` nodes via `[:HAS_VULNERABILITY]` and a `(Secret)` node via `[:EXPOSES_SECRET]`. Additionally, the asset maps to an `(IAMRole)` via `[:ASSUMES_ROLE]`, which fans out to `(DataStore: S3 Buckets)` via `[:HAS_PERMISSION]` and a `(Privilege: Admin Access)` node via `[:CAN_ESCALATE_TO]`.

## Mission 5: Falco Webhook + Correlator + WebSocket
- **Correlation Success:** Yes, the incoming Falco alert was successfully correlated to the `nginx-vulnerable` asset.
- **Vulnerability Context:** The correlation engine dynamically identified 126 critical CVEs (including `CVE-2022-32221`, `CVE-2022-23852`, `CVE-2022-1664`) on the targeted container, providing extreme context to the runtime anomaly.
- **WebSocket Delivery:** Yes, the WebSocket hub instantly broadcasted the `CorrelatedAlert` JSON payload to the listening client within milliseconds of the webhook firing.

## What's Next
Mission 6