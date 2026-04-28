package falco

import (
	"context"
	"database/sql"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"hawkeye/db"
	"hawkeye/graph"
	"hawkeye/normalizer"
)

type Broadcaster interface {
	Broadcast(alert any)
}

func correlate(ctx context.Context, alert FalcoAlert, database *sql.DB, hub Broadcaster, graphClient *graph.Client) {
	containerID := alert.ContainerID()
	containerImage := alert.ContainerImage()

	// Step 1: Query assets where cloud = 'AWS' ORDER BY collected_at DESC LIMIT 10
	query := `SELECT id, name FROM assets WHERE cloud = 'AWS' ORDER BY collected_at DESC LIMIT 10`
	rows, err := database.QueryContext(ctx, query)
	var matchedAssetID, matchedAssetName string

	if err == nil {
		defer rows.Close()
		var bestAssetID, bestAssetName string
		for rows.Next() {
			var id, name string
			if err := rows.Scan(&id, &name); err == nil {
				// simple matching: check if asset name is in container image string
				if strings.Contains(containerImage, name) {
					bestAssetID = id
					bestAssetName = name
					break
				}
			}
		}
		matchedAssetID = bestAssetID
		matchedAssetName = bestAssetName
	} else {
		log.Error().Err(err).Msg("Failed to query assets for correlation")
	}

	// Step 2 & 3: Find critical findings for matched asset and build CorrelatedAlert
	isCorrelated := false
	correlationReason := ""
	relatedCVEs := []string{}
	severity := "HIGH"

	if matchedAssetID != "" {
		findings, err := db.GetFindingsByAsset(database, matchedAssetID)
		if err == nil {
			var criticalCVEs []normalizer.Finding
			for _, f := range findings {
				if f.Type == normalizer.FindingTypeCVE && f.Severity == normalizer.SeverityCritical {
					criticalCVEs = append(criticalCVEs, f)
				}
			}

			if len(criticalCVEs) > 0 {
				isCorrelated = true
				severity = "CRITICAL"

				cveIDs := []string{}
				limit := len(criticalCVEs)
				if limit > 3 {
					limit = 3
				}
				for _, f := range criticalCVEs[:limit] {
					cveIDs = append(cveIDs, f.CVEID)
				}
				relatedCVEs = cveIDs

				correlationReason = "Shell spawned in container with " +
					strconv.Itoa(len(criticalCVEs)) +
					" critical CVEs including: " +
					strings.Join(cveIDs, ", ")
			}
		} else {
			log.Error().Err(err).Msg("Failed to get findings for asset")
		}
	} else {
		matchedAssetName = "unknown"
	}

	correlated := CorrelatedAlert{
		ID:                uuid.New().String(),
		AssetID:           matchedAssetID,
		AssetName:         matchedAssetName,
		ContainerID:       containerID,
		ContainerImage:    containerImage,
		Rule:              alert.Rule,
		Priority:          alert.Priority,
		ProcessName:       alert.ProcessName(),
		UserName:          alert.UserName(),
		IsCorrelated:      isCorrelated,
		CorrelationReason: correlationReason,
		Severity:          severity,
		Timestamp:         alert.Time,
		RelatedCVEs:       relatedCVEs,
	}

	// Step 4: Update runtime_alerts in DB
	err = db.UpdateAlertCorrelation(database, containerID, matchedAssetID, isCorrelated, correlationReason)
	if err != nil {
		log.Error().Err(err).Msg("Failed to update alert correlation")
	}

	// Step 5: Add RuntimeEvent to Neo4j
	if graphClient != nil {
		params := map[string]any{
			"id":        correlated.ID,
			"rule":      correlated.Rule,
			"priority":  correlated.Priority,
			"timestamp": correlated.Timestamp,
			"process":   correlated.ProcessName,
			"asset_id":  matchedAssetID,
		}

		var neoErr error
		if matchedAssetID != "" {
			neoErr = graphClient.RunWrite(ctx, `
				MERGE (e:RuntimeEvent {id: $id})
				SET e.rule = $rule,
					e.priority = $priority,
					e.timestamp = $timestamp,
					e.process = $process
				WITH e
				MATCH (a:Asset {id: $asset_id})
				MERGE (a)-[:OBSERVED {timestamp: $timestamp}]->(e)
			`, params)
		} else {
			neoErr = graphClient.RunWrite(ctx, `
				MERGE (e:RuntimeEvent {id: $id})
				SET e.rule = $rule,
					e.priority = $priority,
					e.timestamp = $timestamp,
					e.process = $process
			`, params)
		}
		if neoErr != nil {
			log.Error().Err(neoErr).Msg("Failed to add RuntimeEvent to Neo4j")
		}
	}

	// Step 6: Broadcast to all WebSocket clients
	hub.Broadcast(correlated)
}
