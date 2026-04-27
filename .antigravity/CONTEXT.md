# Hawkeye — Full Project Context

## What Hawkeye Is
Hawkeye is a CNAPP (Cloud Native Application Protection Platform).
It scans AWS ECS and GCP Cloud Run containers for security issues,
builds a Neo4j security graph, finds attack paths from the internet
to sensitive data, and uses Falco + eBPF for live runtime detection.

## The Winning Demo Flow
1. User pastes AWS + GCP credentials into UI
2. Platform discovers all ECS + Cloud Run assets (agentless)
3. Scans every container image for CVEs using Trivy
4. Scans IAM roles, secrets in env vars, network exposure
5. Builds Neo4j graph of all assets + relationships
6. Finds: "Internet → nginx:1.19 (CVE-2023-1234) → IAM Role → S3"
7. User execs into demo container
8. Falco detects shell spawned, correlates with CVE finding
9. Dashboard shows LIVE: "Active exploitation attempt on container
   that has CVE-2023-1234"
10. Judge sees agentless + runtime correlated = wins

## Complete Tech Stack

Backend language:    Go 1.22
HTTP framework:      github.com/gin-gonic/gin
CORS:                github.com/gin-contrib/cors
Logging:             github.com/rs/zerolog
Config:              github.com/spf13/viper
UUID:                github.com/google/uuid
WebSocket:           github.com/gorilla/websocket

PostgreSQL driver:   github.com/lib/pq
Neo4j driver:        github.com/neo4j/neo4j-go-driver/v5

AWS SDK:             github.com/aws/aws-sdk-go-v2
AWS services used:   config, sts, ecs, iam, ec2, ecr

GCP SDK:             google.golang.org/api
GCP services used:   run/v1, iam, cloudresourcemanager

CVE scanning:        Trivy binary via exec.Command
                     (trivy is installed on the system)

Frontend:            React 18 + TypeScript
Build tool:          Vite
Styling:             Tailwind CSS (dark mode)
Components:          shadcn/ui
Graph viz:           ReactFlow
Charts:              Recharts
State:               Zustand
HTTP client:         Axios
Routing:             react-router-dom

Runtime detection:   Falco with eBPF
Falco integration:   webhook → Go API → correlator → WebSocket

## Project Structure
Hawkeye/
├── .antigravity/
│   ├── rules.md
│   ├── CONTEXT.md
│   └── PROGRESS.md
├── backend/
│   ├── main.go
│   ├── go.mod
│   ├── config/
│   │   ├── doc.go
│   │   └── config.go
│   ├── collector/
│   │   ├── doc.go
│   │   ├── aws_ecs.go
│   │   └── gcp_cloudrun.go
│   ├── normalizer/
│   │   ├── doc.go
│   │   ├── types.go
│   │   ├── aws_mapper.go
│   │   └── gcp_mapper.go
│   ├── scanner/
│   │   ├── doc.go
│   │   ├── cve.go
│   │   ├── secrets.go
│   │   ├── iam.go
│   │   └── network.go
│   ├── graph/
│   │   ├── doc.go
│   │   ├── client.go
│   │   ├── schema.go
│   │   ├── builder.go
│   │   └── paths.go
│   ├── falco/
│   │   ├── doc.go
│   │   ├── webhook.go
│   │   ├── correlator.go
│   │   └── rules/
│   │       └── hawkeye.yaml
│   ├── api/
│   │   ├── doc.go
│   │   ├── server.go
│   │   ├── handlers.go
│   │   └── websocket.go
│   └── db/
│       ├── doc.go
│       ├── schema.sql
│       └── migrate.go
└── frontend/
    ├── src/
    │   ├── App.tsx
    │   ├── main.tsx
    │   ├── store/
    │   │   └── scanStore.ts
    │   ├── api/
    │   │   └── client.ts
    │   ├── pages/
    │   │   ├── Connect.tsx
    │   │   ├── Dashboard.tsx
    │   │   ├── AttackPaths.tsx
    │   │   └── LiveThreats.tsx
    │   └── components/
    │       ├── Sidebar.tsx
    │       ├── SecurityScore.tsx
    │       ├── FindingCard.tsx
    │       ├── AttackPathGraph.tsx
    │       └── AlertFeed.tsx
    ├── package.json
    └── vite.config.ts

## Core Types — Defined Once in normalizer/types.go

CloudProvider: "AWS" | "GCP"
AssetType: "COMPUTE" | "SERVERLESS" | "STORAGE" | "DATABASE" 
           "IDENTITY" | "NETWORK"
Severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
FindingType: "CVE" | "EXPOSED_SECRET" | "MISCONFIGURATION" 
             "IAM_ISSUE"

UnifiedAsset struct fields:
  ID string, NativeID string, Cloud CloudProvider
  AccountID string, Region string, Name string
  Type AssetType, SubType string
  IsPublic bool, IsRunning bool, Image string
  PublicIP string, PrivateIP string
  ExposedPort int, VpcID string
  AttachedRoleARN string, IAMAnalysis *IAMAnalysis
  EnvVars []EnvVar, Privileged bool, RunAsRoot bool
  Tags map[string]string
  Findings []Finding
  RiskScore int
  CollectedAt time.Time, RawData interface{}

IAMAnalysis struct fields:
  RoleARN string, IsAdmin bool, IsOverprivileged bool
  DangerousPermissions []string
  CanReachS3 bool, CanReachSecrets bool
  CanReachDatabase bool, CanEscalatePrivileges bool
  EscalationPath []string

Finding struct fields:
  ID string, AssetID string
  Type FindingType, Severity Severity
  Title string, Description string, Fix string
  CVEID string, Package string
  InstalledVersion string, FixedVersion string
  CVSS float64, HasExploit bool
  SecretType string, EnvVarName string, IsValid bool
  SubType string, CreatedAt time.Time

AttackPath struct fields:
  ID string, Severity Severity
  Title string, Score int
  Steps []PathStep, Fixes []Fix

PathStep struct fields:
  NodeID string, NodeName string
  NodeType string, Icon string
  Relationship string, Reason string

Fix struct fields:
  Priority int, Action string, Impact string

ScanResult struct fields:
  Assets []UnifiedAsset, Findings []Finding
  AttackPaths []AttackPath, Summary Summary

Summary struct fields:
  TotalAssets int, TotalFindings int
  CriticalFindings int, HighFindings int
  AttackPathsFound int, SecurityScore int

## PostgreSQL Schema

assets table:
  id UUID PRIMARY KEY
  native_id TEXT UNIQUE
  cloud TEXT, account_id TEXT, region TEXT
  name TEXT, type TEXT, sub_type TEXT
  is_public BOOLEAN, is_running BOOLEAN
  image TEXT, attached_role_arn TEXT
  risk_score INT DEFAULT 0
  raw_data JSONB, collected_at TIMESTAMPTZ
  updated_at TIMESTAMPTZ DEFAULT NOW()

findings table:
  id UUID PRIMARY KEY
  asset_id UUID REFERENCES assets(id) ON DELETE CASCADE
  type TEXT, severity TEXT
  title TEXT, description TEXT, fix TEXT
  cve_id TEXT, package TEXT
  installed_version TEXT, fixed_version TEXT
  cvss FLOAT, has_exploit BOOLEAN DEFAULT FALSE
  secret_type TEXT, env_var_name TEXT
  is_valid BOOLEAN DEFAULT FALSE
  created_at TIMESTAMPTZ DEFAULT NOW()

runtime_alerts table:
  id UUID PRIMARY KEY
  asset_id UUID REFERENCES assets(id) ON DELETE SET NULL
  rule_name TEXT, priority TEXT
  container_id TEXT, container_image TEXT
  raw_alert JSONB
  is_correlated BOOLEAN DEFAULT FALSE
  correlation_reason TEXT
  created_at TIMESTAMPTZ DEFAULT NOW()

## Neo4j Graph Schema

Node labels and key properties:
  :Asset         {id, name, cloud, type, sub_type,
                  is_public, risk_score, image, region}
  :Vulnerability {cve_id, cvss, severity, has_exploit, package}
  :IAMRole       {arn, name, is_admin, is_overprivileged}
  :DataStore     {id, name, service}
  :Secret        {id, secret_type, env_var, is_valid}
  :Internet      {id: "INTERNET"}
  :Privilege     {id: "ADMIN_ACCESS"}
  :RuntimeEvent  {id, rule, priority, timestamp}

Relationship types:
  [:CAN_REACH {port}]
  [:ASSUMES_ROLE]
  [:HAS_VULNERABILITY {cvss, severity}]
  [:HAS_PERMISSION {action, resource}]
  [:EXPOSES_SECRET]
  [:CAN_ESCALATE_TO]
  [:OBSERVED {timestamp, rule}]

## API Endpoints

POST /api/collect/aws    body: {access_key, secret_key, region}
POST /api/collect/gcp    body: {credentials_json, project_id}
POST /api/scan           body: {aws: {...}, gcp: {...}}
GET  /api/attack-paths   returns: []AttackPath
GET  /api/assets         returns: []UnifiedAsset
GET  /api/findings       returns: []Finding
GET  /api/alerts         returns: []RuntimeAlert
GET  /api/ws             WebSocket upgrade
POST /api/falco/webhook  Falco alert receiver
GET  /health             returns: {status, postgres, neo4j}

## Environment Variables
PORT=8080
DATABASE_URL=postgres://postgres:password@localhost:5432/hawkeye
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=password
LOG_LEVEL=debug

## Demo Environment (on your AWS account)
ECS Cluster: hawkeye-demo
  Service 1: nginx:1.19 (known CVEs + public IP + bad IAM)
    Task role: hawkeye-demo-role (has s3:* on all buckets)
    Security group: port 80 open to 0.0.0.0/0
    Env var: DB_PASSWORD=supersecret123 (fake, for demo)
  Service 2: node:14-alpine (has CVEs)
GCP Project: your project
  Cloud Run: hawkeye-demo-api
    Image: python:3.8
    Invoker: allUsers (public, no auth)
    Service account: with storage.admin role
Falco: running on EC2 hosting ECS tasks
  Webhook: POST http://<your-ip>:8080/api/falco/webhook