package scanner

import (
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"hawkeye/normalizer"
)

var (
	awsAccessKeyRegex = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	stripeKeyRegex    = regexp.MustCompile(`sk_live_[a-zA-Z0-9]{20,}`)
	privateKeyRegex   = regexp.MustCompile(`-----BEGIN .{0,10}PRIVATE KEY-----`)
	dbURLRegex        = regexp.MustCompile(`(?i)(postgres|mysql|mongodb|redis):\/\/[^:]+:[^@]+@`)
)

func ScanSecrets(asset normalizer.UnifiedAsset) []normalizer.Finding {
	var findings []normalizer.Finding

	placeholders := map[string]bool{
		"changeme": true, "password": true, "secret": true, "example": true,
		"your-key-here": true, "xxx": true, "todo": true, "fixme": true, "placeholder": true,
	}

	for _, envVar := range asset.EnvVars {
		var secretType string
		var severity normalizer.Severity
		matched := false

		if awsAccessKeyRegex.MatchString(envVar.Value) {
			secretType = "AWS_ACCESS_KEY"
			severity = normalizer.SeverityCritical
			matched = true
		} else if stripeKeyRegex.MatchString(envVar.Value) {
			secretType = "STRIPE_LIVE_KEY"
			severity = normalizer.SeverityCritical
			matched = true
		} else if privateKeyRegex.MatchString(envVar.Value) {
			secretType = "PRIVATE_KEY"
			severity = normalizer.SeverityCritical
			matched = true
		} else if dbURLRegex.MatchString(envVar.Value) {
			secretType = "DATABASE_URL_WITH_CREDENTIALS"
			severity = normalizer.SeverityHigh
			matched = true
		} else {
			nameUpper := strings.ToUpper(envVar.Name)
			if strings.Contains(nameUpper, "PASSWORD") || strings.Contains(nameUpper, "PASSWD") ||
				strings.Contains(nameUpper, "SECRET") || strings.Contains(nameUpper, "API_KEY") ||
				strings.Contains(nameUpper, "PRIVATE_KEY") || strings.Contains(nameUpper, "TOKEN") ||
				strings.Contains(nameUpper, "CREDENTIAL") {
				
				if len(envVar.Value) > 8 {
					valLower := strings.ToLower(envVar.Value)
					if !placeholders[valLower] {
						secretType = "GENERIC_SECRET"
						severity = normalizer.SeverityHigh
						matched = true
					}
				}
			}
		}

		if matched {
			findings = append(findings, normalizer.Finding{
				ID:          uuid.New().String(),
				AssetID:     asset.ID,
				Type:        normalizer.FindingTypeExposedSecret,
				Severity:    severity,
				Title:       "Exposed " + secretType + " in env var " + envVar.Name,
				Description: "Secret found in environment variable " + envVar.Name + ". This is accessible to anyone with ECS describe access.",
				Fix:         "Remove from environment variables immediately. Use AWS Secrets Manager instead. Rotate the credential now.",
				SecretType:  secretType,
				EnvVarName:  envVar.Name,
				IsValid:     true,
				CreatedAt:   time.Now().UTC(),
			})
		}
	}

	return findings
}
