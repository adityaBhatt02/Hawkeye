package normalizer

import "time"

type CloudProvider string
type AssetType string
type Severity string
type FindingType string

const (
	CloudProviderAWS CloudProvider = "AWS"
	CloudProviderGCP CloudProvider = "GCP"

	AssetTypeCompute    AssetType = "COMPUTE"
	AssetTypeServerless AssetType = "SERVERLESS"
	AssetTypeStorage    AssetType = "STORAGE"
	AssetTypeDatabase   AssetType = "DATABASE"
	AssetTypeIdentity   AssetType = "IDENTITY"
	AssetTypeNetwork    AssetType = "NETWORK"

	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"

	FindingTypeCVE             FindingType = "CVE"
	FindingTypeExposedSecret   FindingType = "EXPOSED_SECRET"
	FindingTypeMisconfiguration FindingType = "MISCONFIGURATION"
	FindingTypeIAMIssue        FindingType = "IAM_ISSUE"
)

type EnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type IAMAnalysis struct {
	RoleARN              string   `json:"role_arn"`
	IsAdmin              bool     `json:"is_admin"`
	IsOverprivileged     bool     `json:"is_overprivileged"`
	DangerousPermissions []string `json:"dangerous_permissions"`
	CanReachS3           bool     `json:"can_reach_s3"`
	CanReachSecrets      bool     `json:"can_reach_secrets"`
	CanReachDatabase     bool     `json:"can_reach_database"`
	CanEscalatePrivileges bool    `json:"can_escalate_privileges"`
	EscalationPath       []string `json:"escalation_path"`
}

type Finding struct {
	ID               string      `json:"id"`
	AssetID          string      `json:"asset_id"`
	Type             FindingType `json:"type"`
	Severity         Severity    `json:"severity"`
	Title            string      `json:"title"`
	Description      string      `json:"description"`
	Fix              string      `json:"fix"`
	CVEID            string      `json:"cve_id"`
	Package          string      `json:"package"`
	InstalledVersion string      `json:"installed_version"`
	FixedVersion     string      `json:"fixed_version"`
	CVSS             float64     `json:"cvss"`
	HasExploit       bool        `json:"has_exploit"`
	SecretType       string      `json:"secret_type"`
	EnvVarName       string      `json:"env_var_name"`
	IsValid          bool        `json:"is_valid"`
	SubType          string      `json:"sub_type"`
	CreatedAt        time.Time   `json:"created_at"`
}

type UnifiedAsset struct {
	ID              string        `json:"id"`
	NativeID        string        `json:"native_id"`
	Cloud           CloudProvider `json:"cloud"`
	AccountID       string        `json:"account_id"`
	Region          string        `json:"region"`
	Name            string        `json:"name"`
	Type            AssetType     `json:"type"`
	SubType         string        `json:"sub_type"`
	IsPublic        bool          `json:"is_public"`
	IsRunning       bool          `json:"is_running"`
	Image           string        `json:"image"`
	PublicIP        string        `json:"public_ip"`
	PrivateIP       string        `json:"private_ip"`
	ExposedPort     int           `json:"exposed_port"`
	VpcID           string        `json:"vpc_id"`
	AttachedRoleARN string        `json:"attached_role_arn"`
	IAMAnalysis     *IAMAnalysis  `json:"iam_analysis"`
	EnvVars         []EnvVar      `json:"env_vars"`
	Privileged      bool          `json:"privileged"`
	RunAsRoot       bool          `json:"run_as_root"`
	Tags            map[string]string `json:"tags"`
	Findings        []Finding     `json:"findings"`
	RiskScore       int           `json:"risk_score"`
	CollectedAt     time.Time     `json:"collected_at"`
	RawData         interface{}   `json:"raw_data"`
}

type PathStep struct {
	NodeID       string `json:"node_id"`
	NodeName     string `json:"node_name"`
	NodeType     string `json:"node_type"`
	Icon         string `json:"icon"`
	Relationship string `json:"relationship"`
	Reason       string `json:"reason"`
}

type Fix struct {
	Priority int    `json:"priority"`
	Action   string `json:"action"`
	Impact   string `json:"impact"`
}

type AttackPath struct {
	ID       string     `json:"id"`
	Severity Severity   `json:"severity"`
	Title    string     `json:"title"`
	Score    int        `json:"score"`
	Steps    []PathStep `json:"steps"`
	Fixes    []Fix      `json:"fixes"`
}

type Summary struct {
	TotalAssets      int `json:"total_assets"`
	TotalFindings    int `json:"total_findings"`
	CriticalFindings int `json:"critical_findings"`
	HighFindings     int `json:"high_findings"`
	AttackPathsFound int `json:"attack_paths_found"`
	SecurityScore    int `json:"security_score"`
}

type ScanResult struct {
	Assets      []UnifiedAsset `json:"assets"`
	Findings    []Finding      `json:"findings"`
	AttackPaths []AttackPath   `json:"attack_paths"`
	Summary     Summary        `json:"summary"`
}

type RuntimeAlert struct {
	ID                string    `json:"id"`
	AssetID           string    `json:"asset_id"`
	RuleName          string    `json:"rule_name"`
	Priority          string    `json:"priority"`
	ContainerID       string    `json:"container_id"`
	ContainerImage    string    `json:"container_image"`
	IsCorrelated      bool      `json:"is_correlated"`
	CorrelationReason string    `json:"correlation_reason"`
	CreatedAt         time.Time `json:"created_at"`
}
