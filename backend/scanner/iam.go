package scanner

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/google/uuid"
	"hawkeye/normalizer"
)

type policyDocument struct {
	Statement []struct {
		Effect   string      `json:"Effect"`
		Action   interface{} `json:"Action"`
		Resource interface{} `json:"Resource"`
	} `json:"Statement"`
}

func AnalyzeIAM(ctx context.Context, asset normalizer.UnifiedAsset, accessKey, secretKey, region string) (*normalizer.IAMAnalysis, []normalizer.Finding, error) {
	if asset.AttachedRoleARN == "" {
		return nil, nil, nil
	}

	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")),
	)
	if err != nil {
		return nil, nil, err
	}

	iamClient := iam.NewFromConfig(cfg)

	parts := strings.Split(asset.AttachedRoleARN, "/")
	roleName := parts[len(parts)-1]

	var allDocuments []string

	attachedOut, err := iamClient.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{
		RoleName: &roleName,
	})
	if err == nil {
		for _, pol := range attachedOut.AttachedPolicies {
			polOut, err := iamClient.GetPolicy(ctx, &iam.GetPolicyInput{
				PolicyArn: pol.PolicyArn,
			})
			if err == nil && polOut.Policy != nil {
				verOut, err := iamClient.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{
					PolicyArn: pol.PolicyArn,
					VersionId: polOut.Policy.DefaultVersionId,
				})
				if err == nil && verOut.PolicyVersion != nil && verOut.PolicyVersion.Document != nil {
					decoded, err := url.QueryUnescape(*verOut.PolicyVersion.Document)
					if err == nil {
						allDocuments = append(allDocuments, decoded)
					}
				}
			}
		}
	}

	inlineOut, err := iamClient.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{
		RoleName: &roleName,
	})
	if err == nil {
		for _, polName := range inlineOut.PolicyNames {
			polOut, err := iamClient.GetRolePolicy(ctx, &iam.GetRolePolicyInput{
				RoleName:   &roleName,
				PolicyName: &polName,
			})
			if err == nil && polOut.PolicyDocument != nil {
				decoded, err := url.QueryUnescape(*polOut.PolicyDocument)
				if err == nil {
					allDocuments = append(allDocuments, decoded)
				}
			}
		}
	}

	analysis := &normalizer.IAMAnalysis{
		RoleARN:              asset.AttachedRoleARN,
		DangerousPermissions: []string{},
		EscalationPath:       []string{},
	}

	var hasPassRole, hasCreateRole, hasAttachPolicy, hasCreatePolicyVersion bool

	for _, docStr := range allDocuments {
		var doc policyDocument
		if err := json.Unmarshal([]byte(docStr), &doc); err != nil {
			continue
		}

		for _, stmt := range doc.Statement {
			if stmt.Effect != "Allow" {
				continue
			}

			var actions []string
			switch v := stmt.Action.(type) {
			case string:
				actions = append(actions, v)
			case []interface{}:
				for _, a := range v {
					if str, ok := a.(string); ok {
						actions = append(actions, str)
					}
				}
			}

			var resources []string
			switch v := stmt.Resource.(type) {
			case string:
				resources = append(resources, v)
			case []interface{}:
				for _, r := range v {
					if str, ok := r.(string); ok {
						resources = append(resources, str)
					}
				}
			}

			hasWildcardAction := false
			hasWildcardResource := false

			for _, a := range actions {
				if a == "*" {
					hasWildcardAction = true
				}
				if strings.HasSuffix(a, ":*") {
					analysis.IsOverprivileged = true
					analysis.DangerousPermissions = append(analysis.DangerousPermissions, a)
				}

				aLower := strings.ToLower(a)
				if aLower == "s3:*" || aLower == "s3:getobject" || aLower == "s3:putobject" || aLower == "s3:deleteobject" {
					analysis.CanReachS3 = true
				}
				if strings.Contains(aLower, "secretsmanager") {
					analysis.CanReachSecrets = true
				}
				if strings.Contains(aLower, "rds") || strings.Contains(aLower, "dynamodb") {
					analysis.CanReachDatabase = true
				}

				if strings.Contains(aLower, "iam:passrole") {
					hasPassRole = true
				}
				if strings.Contains(aLower, "iam:createrole") {
					hasCreateRole = true
				}
				if strings.Contains(aLower, "iam:attachrolepolicy") {
					hasAttachPolicy = true
				}
				if strings.Contains(aLower, "iam:createpolicyversion") {
					hasCreatePolicyVersion = true
				}
			}

			for _, r := range resources {
				if r == "*" {
					hasWildcardResource = true
				}
			}

			if hasWildcardAction && hasWildcardResource {
				analysis.IsAdmin = true
			}
		}
	}

	if (hasPassRole && hasCreateRole) || hasCreatePolicyVersion || (hasPassRole && hasAttachPolicy) {
		analysis.CanEscalatePrivileges = true
		if hasPassRole {
			analysis.EscalationPath = append(analysis.EscalationPath, "iam:PassRole")
		}
		if hasCreateRole {
			analysis.EscalationPath = append(analysis.EscalationPath, "iam:CreateRole")
		}
		if hasAttachPolicy {
			analysis.EscalationPath = append(analysis.EscalationPath, "iam:AttachRolePolicy")
		}
		if hasCreatePolicyVersion {
			analysis.EscalationPath = append(analysis.EscalationPath, "iam:CreatePolicyVersion")
		}
	}

	var findings []normalizer.Finding

	if analysis.IsAdmin {
		findings = append(findings, normalizer.Finding{
			ID:          uuid.New().String(),
			AssetID:     asset.ID,
			Type:        normalizer.FindingTypeIAMIssue,
			Severity:    normalizer.SeverityCritical,
			Title:       "Role has AdministratorAccess",
			Description: "The IAM role has '*' permissions on '*' resources.",
			Fix:         "Remove AdministratorAccess. Use least privilege.",
			CreatedAt:   time.Now().UTC(),
		})
	} else if analysis.IsOverprivileged {
		findings = append(findings, normalizer.Finding{
			ID:          uuid.New().String(),
			AssetID:     asset.ID,
			Type:        normalizer.FindingTypeIAMIssue,
			Severity:    normalizer.SeverityHigh,
			Title:       "Role has wildcard permissions: " + strings.Join(analysis.DangerousPermissions, ", "),
			Description: "The IAM role contains actions ending in ':*'",
			Fix:         "Replace wildcard with specific actions needed",
			CreatedAt:   time.Now().UTC(),
		})
	}

	if analysis.CanEscalatePrivileges {
		findings = append(findings, normalizer.Finding{
			ID:          uuid.New().String(),
			AssetID:     asset.ID,
			Type:        normalizer.FindingTypeIAMIssue,
			Severity:    normalizer.SeverityCritical,
			Title:       "Role can escalate to admin via: " + strings.Join(analysis.EscalationPath, ", "),
			Description: "The role has permissions that allow privilege escalation.",
			Fix:         "Remove iam:PassRole and iam:CreateRole combination",
			CreatedAt:   time.Now().UTC(),
		})
	}

	return analysis, findings, nil
}
