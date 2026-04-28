package graph

import (
	"context"
	"database/sql"
	"strings"

	"github.com/rs/zerolog/log"

	"hawkeye/db"
	"hawkeye/normalizer"
)

func BuildGraph(ctx context.Context, client *Client, database *sql.DB) error {
	assets, err := db.GetAllAssets(database)
	if err != nil {
		return err
	}

	findings, err := db.GetAllFindings(database)
	if err != nil {
		return err
	}

	// Step 3: Create static nodes
	err = client.RunWrite(ctx, "MERGE (i:Internet {id: 'INTERNET'}) SET i.label = 'Internet'", nil)
	if err != nil {
		return err
	}

	err = client.RunWrite(ctx, "MERGE (p:Privilege {id: 'ADMIN_ACCESS'}) SET p.label = 'Full Admin Access'", nil)
	if err != nil {
		return err
	}

	nodesBuilt := 2
	relationshipsBuilt := 0

	for _, asset := range assets {
		// Step 4: For each asset, create Asset node
		params := map[string]any{
			"id":         asset.ID,
			"name":       asset.Name,
			"cloud":      string(asset.Cloud),
			"type":       string(asset.Type),
			"sub_type":   asset.SubType,
			"is_public":  asset.IsPublic,
			"image":      asset.Image,
			"region":     asset.Region,
			"risk_score": asset.RiskScore,
		}
		
		err = client.RunWrite(ctx, `
			MERGE (a:Asset {id: $id})
			SET a.name = $name,
				a.label = $name,
				a.cloud = $cloud,
				a.type = $type,
				a.sub_type = $sub_type,
				a.is_public = $is_public,
				a.image = $image,
				a.region = $region,
				a.risk_score = $risk_score
		`, params)
		if err != nil {
			return err
		}
		nodesBuilt++

		// Step 5: If asset.IsPublic == true
		if asset.IsPublic {
			err = client.RunWrite(ctx, `
				MATCH (i:Internet {id: 'INTERNET'})
				MATCH (a:Asset {id: $asset_id})
				MERGE (i)-[:CAN_REACH {port: $port, reason: 'Public IP assigned'}]->(a)
			`, map[string]any{
				"asset_id": asset.ID,
				"port":     asset.ExposedPort,
			})
			if err != nil {
				return err
			}
			relationshipsBuilt++
		}

		// Collect findings for this asset
		assetFindings := []normalizer.Finding{}
		for _, f := range findings {
			if f.AssetID == asset.ID {
				assetFindings = append(assetFindings, f)
			}
		}

		// Step 6: If asset.AttachedRoleARN != ""
		if asset.AttachedRoleARN != "" {
			isAdmin := false
			isOverprivileged := false

			for _, f := range assetFindings {
				if f.Type == normalizer.FindingTypeIAMIssue {
					if strings.Contains(strings.ToLower(f.Title), "escalate") || strings.Contains(strings.ToLower(f.Title), "admin") {
						isAdmin = true
					}
					if strings.Contains(strings.ToLower(f.Title), "wildcard") || strings.Contains(strings.ToLower(f.Title), ":*") {
						isOverprivileged = true
					}
				}
			}

			parts := strings.Split(asset.AttachedRoleARN, "/")
			roleName := parts[len(parts)-1]

			err = client.RunWrite(ctx, `
				MERGE (r:IAMRole {arn: $arn})
				SET r.name = $name,
					r.label = $name,
					r.is_admin = $is_admin,
					r.is_overprivileged = $is_overprivileged
			`, map[string]any{
				"arn":               asset.AttachedRoleARN,
				"name":              roleName,
				"is_admin":          isAdmin,
				"is_overprivileged": isOverprivileged,
			})
			if err != nil {
				return err
			}
			nodesBuilt++

			err = client.RunWrite(ctx, `
				MATCH (a:Asset {id: $asset_id})
				MATCH (r:IAMRole {arn: $arn})
				MERGE (a)-[:ASSUMES_ROLE]->(r)
			`, map[string]any{
				"asset_id": asset.ID,
				"arn":      asset.AttachedRoleARN,
			})
			if err != nil {
				return err
			}
			relationshipsBuilt++

			// Step 7: DataStore nodes and relationships
			services := map[string]map[string]string{
				"s3":             {"id": "S3_STORE", "name": "S3 Buckets", "icon": "🗄️"},
				"secretsmanager": {"id": "SECRETS_STORE", "name": "Secrets Manager", "icon": "🔐"},
				"dynamodb":       {"id": "DYNAMO_STORE", "name": "DynamoDB", "icon": "🗃️"},
				"iam":            {"id": "IAM_SERVICE", "name": "IAM Service", "icon": "🛡️"},
			}

			for _, f := range assetFindings {
				if f.Type == normalizer.FindingTypeIAMIssue {
					titleLower := strings.ToLower(f.Title)

					// Check for specific services
					for svc, data := range services {
						if strings.Contains(titleLower, svc) {
							err = client.RunWrite(ctx, `
								MERGE (d:DataStore {id: $id})
								SET d.name = $name, d.label = $name, d.service = $service
							`, map[string]any{
								"id":      data["id"],
								"name":    data["name"],
								"service": svc,
							})
							if err != nil {
								return err
							}
							nodesBuilt++

							err = client.RunWrite(ctx, `
								MATCH (r:IAMRole {arn: $arn})
								MATCH (d:DataStore {id: $datastore_id})
								MERGE (r)-[:HAS_PERMISSION {action: $action}]->(d)
							`, map[string]any{
								"arn":          asset.AttachedRoleARN,
								"datastore_id": data["id"],
								"action":       svc + " access",
							})
							if err != nil {
								return err
							}
							relationshipsBuilt++
						}
					}

					// Check for escalation
					if strings.Contains(titleLower, "escalate") {
						err = client.RunWrite(ctx, `
							MATCH (r:IAMRole {arn: $arn})
							MATCH (p:Privilege {id: 'ADMIN_ACCESS'})
							MERGE (r)-[:CAN_ESCALATE_TO {reason: $reason}]->(p)
						`, map[string]any{
							"arn":    asset.AttachedRoleARN,
							"reason": f.Title,
						})
						if err != nil {
							return err
						}
						relationshipsBuilt++
					}
				}
			}
		}

		openPorts := []string{}
		hasOpenPorts := false

		for _, f := range assetFindings {
			switch f.Type {
			case normalizer.FindingTypeCVE:
				// Step 8: Vulnerability node
				err = client.RunWrite(ctx, `
					MERGE (v:Vulnerability {cve_id: $cve_id})
					SET v.cvss = $cvss,
						v.severity = $severity,
						v.has_exploit = $has_exploit,
						v.package = $package
				`, map[string]any{
					"cve_id":      f.CVEID,
					"cvss":        f.CVSS,
					"severity":    string(f.Severity),
					"has_exploit": f.HasExploit,
					"package":     f.Package,
				})
				if err != nil {
					return err
				}
				nodesBuilt++

				err = client.RunWrite(ctx, `
					MATCH (a:Asset {id: $asset_id})
					MATCH (v:Vulnerability {cve_id: $cve_id})
					MERGE (a)-[:HAS_VULNERABILITY {cvss: $cvss, severity: $severity}]->(v)
				`, map[string]any{
					"asset_id": asset.ID,
					"cve_id":   f.CVEID,
					"cvss":     f.CVSS,
					"severity": string(f.Severity),
				})
				if err != nil {
					return err
				}
				relationshipsBuilt++

			case normalizer.FindingTypeExposedSecret:
				// Step 9: Secret node
				err = client.RunWrite(ctx, `
					MERGE (s:Secret {id: $id})
					SET s.secret_type = $secret_type,
						s.env_var = $env_var,
						s.is_valid = $is_valid
				`, map[string]any{
					"id":          f.ID,
					"secret_type": f.SecretType,
					"env_var":     f.EnvVarName,
					"is_valid":    f.IsValid,
				})
				if err != nil {
					return err
				}
				nodesBuilt++

				err = client.RunWrite(ctx, `
					MATCH (a:Asset {id: $asset_id})
					MATCH (s:Secret {id: $id})
					MERGE (a)-[:EXPOSES_SECRET]->(s)
				`, map[string]any{
					"asset_id": asset.ID,
					"id":       f.ID,
				})
				if err != nil {
					return err
				}
				relationshipsBuilt++

			case normalizer.FindingTypeMisconfiguration:
				// Step 10: Network findings
				if strings.Contains(f.Title, "port") {
					hasOpenPorts = true
					openPorts = append(openPorts, f.Title)
					
					// Update CAN_REACH edge if open to internet
					if strings.Contains(f.Title, "entire internet") || strings.Contains(f.Title, "0.0.0.0") {
						err = client.RunWrite(ctx, `
							MATCH (i:Internet {id: 'INTERNET'})
							MATCH (a:Asset {id: $asset_id})
							MERGE (i)-[:CAN_REACH {port: $port, reason: $reason}]->(a)
						`, map[string]any{
							"asset_id": asset.ID,
							"port":     f.Title, // store title as port
							"reason":   "Misconfiguration exposed port",
						})
						if err != nil {
							return err
						}
						relationshipsBuilt++
					}
				}
			}
		}

		if hasOpenPorts {
			err = client.RunWrite(ctx, `
				MATCH (a:Asset {id: $asset_id})
				SET a.has_open_ports = true,
					a.open_ports = $ports
			`, map[string]any{
				"asset_id": asset.ID,
				"ports":    strings.Join(openPorts, ", "),
			})
			if err != nil {
				return err
			}
		}
	}

	log.Info().Int("nodes", nodesBuilt).Int("relationships", relationshipsBuilt).Msg("Graph built")
	return nil
}
