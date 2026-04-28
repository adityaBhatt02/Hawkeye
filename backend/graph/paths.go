package graph

import (
	"context"

	"github.com/google/uuid"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"

	"hawkeye/normalizer"
)

func FindAttackPaths(ctx context.Context, client *Client) ([]normalizer.AttackPath, error) {
	var attackPaths []normalizer.AttackPath

	query1 := `
		MATCH path = (i:Internet)-[*1..6]->(d:DataStore)
		WITH path, nodes(path) AS ns, relationships(path) AS rs, length(path) AS pathLen
		RETURN ns, rs, pathLen
		ORDER BY pathLen ASC
		LIMIT 20
	`

	query2 := `
		MATCH path = (i:Internet)-[*1..5]->(p:Privilege)
		WITH path, nodes(path) AS ns, relationships(path) AS rs, length(path) AS pathLen
		RETURN ns, rs, pathLen
		ORDER BY pathLen ASC
		LIMIT 10
	`

	query3 := `
		MATCH (i:Internet)-[:CAN_REACH]->(a:Asset)-[:EXPOSES_SECRET]->(s:Secret)
		RETURN a.id AS asset_id, a.name AS asset_name, s.secret_type AS secret_type, s.env_var AS env_var
		LIMIT 10
	`

	// Execute Query 1
	results1, err := client.RunRead(ctx, query1, nil)
	if err == nil {
		for _, record := range results1 {
			nsRaw := record["ns"].([]any)
			rsRaw := record["rs"].([]any)
			pathLen := record["pathLen"].(int64)

			ap := convertPathToAttackPath(nsRaw, rsRaw, pathLen)
			attackPaths = append(attackPaths, ap)
		}
	}

	// Execute Query 2
	results2, err := client.RunRead(ctx, query2, nil)
	if err == nil {
		for _, record := range results2 {
			nsRaw := record["ns"].([]any)
			rsRaw := record["rs"].([]any)
			pathLen := record["pathLen"].(int64)

			ap := convertPathToAttackPath(nsRaw, rsRaw, pathLen)
			attackPaths = append(attackPaths, ap)
		}
	}

	// Execute Query 3
	results3, err := client.RunRead(ctx, query3, nil)
	if err == nil {
		for _, record := range results3 {
			assetID := getStringAny(record["asset_id"])
			assetName := getStringAny(record["asset_name"])
			secretType := getStringAny(record["secret_type"])
			envVar := getStringAny(record["env_var"])

			steps := []normalizer.PathStep{
				{
					NodeID:   "INTERNET",
					NodeName: "Internet",
					NodeType: "INTERNET",
					Icon:     "🌐",
				},
				{
					NodeID:       assetID,
					NodeName:     assetName,
					NodeType:     "COMPUTE",
					Icon:         "🖥️",
					Relationship: "CAN_REACH",
					Reason:       "Publicly accessible",
				},
				{
					NodeID:       "SECRET_" + envVar,
					NodeName:     envVar,
					NodeType:     "SECRET",
					Icon:         "🔑",
					Relationship: "EXPOSES_SECRET",
					Reason:       "Secret exposed in environment",
				},
			}

			ap := normalizer.AttackPath{
				ID:       uuid.New().String(),
				Severity: normalizer.SeverityCritical,
				Title:    "Exposed " + secretType + " on internet-facing container",
				Steps:    steps,
				Fixes: []normalizer.Fix{
					{
						Priority: 1,
						Action:   "Remove secrets from environment variables, use Secrets Manager",
						Impact:   "Prevents credential theft via metadata or logs",
					},
				},
				Score: 100, // Explicitly high for this specific path
			}
			attackPaths = append(attackPaths, ap)
		}
	}

	// Sort attack paths by score descending
	for i := 0; i < len(attackPaths); i++ {
		for j := i + 1; j < len(attackPaths); j++ {
			if attackPaths[j].Score > attackPaths[i].Score {
				temp := attackPaths[i]
				attackPaths[i] = attackPaths[j]
				attackPaths[j] = temp
			}
		}
	}

	return attackPaths, nil
}

func convertPathToAttackPath(nsRaw []any, rsRaw []any, pathLen int64) normalizer.AttackPath {
	steps := []normalizer.PathStep{}

	for i, nRaw := range nsRaw {
		node := nRaw.(neo4j.Node)
		props := node.Props

		step := normalizer.PathStep{
			NodeID:   getString(props, "id"),
			NodeName: getString(props, "name"),
			NodeType: getNodeType(node.Labels),
			Icon:     getIconForLabels(node.Labels),
		}

		if step.NodeID == "" && step.NodeType == "IAM_ROLE" {
			step.NodeID = getString(props, "arn")
		}

		if step.NodeName == "" {
			if step.NodeType == "INTERNET" {
				step.NodeName = "Internet"
			} else if step.NodeType == "PRIVILEGE" {
				step.NodeName = "Admin Access"
			} else {
				step.NodeName = step.NodeID
			}
		}

		if i > 0 && i <= len(rsRaw) {
			rel := rsRaw[i-1].(neo4j.Relationship)
			step.Relationship = rel.Type
			step.Reason = getString(rel.Props, "reason")
		}

		steps = append(steps, step)
	}

	score := scorePathSteps(steps)

	return normalizer.AttackPath{
		ID:       uuid.New().String(),
		Severity: severityFromScore(score),
		Score:    score,
		Title:    buildTitleFromSteps(steps),
		Steps:    steps,
		Fixes:    generateFixesFromSteps(steps),
	}
}

func scorePathSteps(steps []normalizer.PathStep) int {
	score := 0
	for _, step := range steps {
		switch step.NodeType {
		case "INTERNET":
			score += 20
		case "COMPUTE", "SERVERLESS":
			score += 10
		case "IAM_ROLE":
			score += 20
		case "DATA_STORE":
			score += 30
		case "PRIVILEGE":
			score += 40
		case "VULNERABILITY":
			score += 15
		case "SECRET":
			score += 35
		}
	}
	return score
}

func severityFromScore(score int) normalizer.Severity {
	if score >= 80 {
		return normalizer.SeverityCritical
	}
	if score >= 50 {
		return normalizer.SeverityHigh
	}
	if score >= 30 {
		return normalizer.SeverityMedium
	}
	return normalizer.SeverityLow
}

func generateFixesFromSteps(steps []normalizer.PathStep) []normalizer.Fix {
	fixes := []normalizer.Fix{}
	priority := 1
	for _, step := range steps {
		switch step.NodeType {
		case "COMPUTE", "SERVERLESS":
			fixes = append(fixes, normalizer.Fix{
				Priority: priority,
				Action:   "Update container image to latest version",
				Impact:   "Removes known CVE entry points",
			})
			priority++
		case "IAM_ROLE":
			fixes = append(fixes, normalizer.Fix{
				Priority: priority,
				Action:   "Restrict IAM role to minimum required permissions",
				Impact:   "Limits blast radius if container is compromised",
			})
			priority++
		case "SECRET":
			fixes = append(fixes, normalizer.Fix{
				Priority: priority,
				Action:   "Remove secrets from environment variables, use Secrets Manager",
				Impact:   "Prevents credential theft via metadata or logs",
			})
			priority++
		}
	}
	return fixes
}

func buildTitleFromSteps(steps []normalizer.PathStep) string {
	if len(steps) == 0 {
		return "Unknown Path"
	}
	
	lastStep := steps[len(steps)-1]
	
	if lastStep.NodeType == "DATA_STORE" {
		return "Internet to " + lastStep.NodeName
	}
	if lastStep.NodeType == "PRIVILEGE" {
		return "Internet exposure leading to " + lastStep.NodeName
	}
	
	return "Attack path from Internet to " + lastStep.NodeName
}

func getString(props map[string]any, key string) string {
	if val, ok := props[key]; ok {
		if s, ok := val.(string); ok {
			return s
		}
	}
	return ""
}

func getStringAny(val any) string {
	if val == nil {
		return ""
	}
	if s, ok := val.(string); ok {
		return s
	}
	return ""
}

func getNodeType(labels []string) string {
	if len(labels) == 0 {
		return "UNKNOWN"
	}
	switch labels[0] {
	case "Asset":
		return "COMPUTE"
	case "Vulnerability":
		return "VULNERABILITY"
	case "IAMRole":
		return "IAM_ROLE"
	case "DataStore":
		return "DATA_STORE"
	case "Secret":
		return "SECRET"
	case "Internet":
		return "INTERNET"
	case "Privilege":
		return "PRIVILEGE"
	}
	return labels[0]
}

func getIconForLabels(labels []string) string {
	nt := getNodeType(labels)
	switch nt {
	case "COMPUTE":
		return "🖥️"
	case "VULNERABILITY":
		return "🐛"
	case "IAM_ROLE":
		return "🎭"
	case "DATA_STORE":
		return "🗄️"
	case "SECRET":
		return "🔑"
	case "INTERNET":
		return "🌐"
	case "PRIVILEGE":
		return "👑"
	}
	return "🔹"
}
