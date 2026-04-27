# Hawkeye — Agent Rules

## Project Name
Hawkeye — Cloud Native Application Protection Platform (CNAPP)

## Language Rules
- Go 1.22 for all backend code
- React 18 + TypeScript for frontend
- NEVER use fmt.Println — use zerolog always
- NEVER ignore errors — handle or explicitly return them
- NEVER use global variables except DB/Neo4j connection pools
- Every exported function has a godoc comment
- Every package has a doc.go

## Architecture Rules — NON NEGOTIABLE
The data flow is ALWAYS and ONLY:
Cloud API → collector → normalizer → UnifiedAsset → scanner 
→ Finding → graph/builder → Neo4j → graph/paths → AttackPath

- collector packages ONLY call cloud APIs
- normalizer packages ONLY convert raw → UnifiedAsset
- scanner packages ONLY receive UnifiedAsset, never raw data
- graph package ONLY talks to Neo4j
- api package ONLY handles HTTP, calls other packages
- NO package may skip a layer or call a layer out of order

## Security Rules
- NEVER log AWS credentials, GCP credentials, or secrets
- NEVER store credentials in database
- ALL database queries use parameterized statements
- NEVER string-concatenate into Cypher queries
- Credentials live in memory only, scoped to request session

## Error Handling Rules
- Collector error on one region → log + skip + continue others
- Collector error on one cluster → log + skip + continue others  
- Scanner error on one asset → log + skip + continue others
- Graph write error → log + return error to caller
- HTTP handler error → return JSON: {"error": "message"}
- NEVER crash the server on a single asset/scan failure

## Database Rules
- PostgreSQL for: assets, findings, runtime_alerts tables
- Neo4j for: security graph, attack path queries ONLY
- All PostgreSQL writes use INSERT ... ON CONFLICT DO UPDATE
  (upsert by native_id — safe to re-run scans)
- All Neo4j writes use MERGE not CREATE

## Testing Rules
- Every scanner function needs one unit test with mock input
- Use table-driven tests in Go
- Tests live in same package with _test.go suffix

## Naming Rules
- Go files: snake_case
- Go types: PascalCase
- Go functions: camelCase (unexported) or PascalCase (exported)
- Constants: ALL_CAPS for enums
- React components: PascalCase
- React files: PascalCase.tsx