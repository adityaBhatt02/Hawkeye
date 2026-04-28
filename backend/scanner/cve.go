package scanner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/google/uuid"
	"hawkeye/normalizer"
)

type trivyOutput struct {
	Results []struct {
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			CVSS             struct {
				Nvd struct {
					V3Score float64 `json:"V3Score"`
				} `json:"nvd"`
			} `json:"CVSS"`
			Description string   `json:"Description"`
			References  []string `json:"References"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func ScanImage(ctx context.Context, asset normalizer.UnifiedAsset, accessKey, secretKey, region string) ([]normalizer.Finding, error) {
	if _, err := exec.LookPath("trivy"); err != nil {
		return nil, fmt.Errorf("trivy not found: install with 'apt install trivy'")
	}

	if strings.Contains(asset.Image, ".ecr.") {
		cfg, err := config.LoadDefaultConfig(ctx,
			config.WithRegion(region),
			config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")),
		)
		if err == nil {
			ecrClient := ecr.NewFromConfig(cfg)
			tokenOut, err := ecrClient.GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
			if err == nil && len(tokenOut.AuthorizationData) > 0 {
				tokenBytes, err := base64.StdEncoding.DecodeString(*tokenOut.AuthorizationData[0].AuthorizationToken)
				if err == nil {
					parts := strings.SplitN(string(tokenBytes), ":", 2)
					if len(parts) == 2 {
						loginCmd := exec.CommandContext(ctx, "docker", "login", "--username", parts[0], "--password", parts[1], *tokenOut.AuthorizationData[0].ProxyEndpoint)
						loginCmd.Run()
					}
				}
			}
		}
	}

	scanCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(scanCtx,
		"trivy", "image",
		"--format", "json",
		"--severity", "HIGH,CRITICAL",
		"--no-progress",
		"--quiet",
		asset.Image,
	)

	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("trivy scan failed: %w", err)
	}

	var parsedOutput trivyOutput
	if err := json.Unmarshal(output, &parsedOutput); err != nil {
		return nil, fmt.Errorf("failed to parse trivy output: %w", err)
	}

	var findings []normalizer.Finding
	for _, res := range parsedOutput.Results {
		for _, vuln := range res.Vulnerabilities {
			severity := normalizer.SeverityHigh
			if vuln.Severity == "CRITICAL" {
				severity = normalizer.SeverityCritical
			}

			desc := vuln.Description
			if len(desc) > 500 {
				desc = desc[:497] + "..."
			}

			cvssScore := vuln.CVSS.Nvd.V3Score
			hasExploit := cvssScore >= 9.0

			finding := normalizer.Finding{
				ID:               uuid.New().String(),
				AssetID:          asset.ID,
				Type:             normalizer.FindingTypeCVE,
				Severity:         severity,
				Title:            "CVE found: " + vuln.VulnerabilityID + " in " + vuln.PkgName,
				Description:      desc,
				Fix:              "Update " + vuln.PkgName + " from " + vuln.InstalledVersion + " to " + vuln.FixedVersion,
				CVEID:            vuln.VulnerabilityID,
				Package:          vuln.PkgName,
				InstalledVersion: vuln.InstalledVersion,
				FixedVersion:     vuln.FixedVersion,
				CVSS:             cvssScore,
				HasExploit:       hasExploit,
				CreatedAt:        time.Now().UTC(),
			}
			findings = append(findings, finding)
		}
	}

	return findings, nil
}
