package db

import (
	"database/sql"
	"time"

	"github.com/google/uuid"

	"hawkeye/normalizer"
)

func SaveAlert(db *sql.DB, rule, priority, containerID, containerImage string, rawJSON []byte) (string, error) {
	id := uuid.New().String()
	query := `
		INSERT INTO runtime_alerts (
			id, rule_name, priority, container_id, container_image, raw_alert, created_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7
		)
	`
	_, err := db.Exec(query,
		id,
		rule,
		priority,
		containerID,
		containerImage,
		rawJSON,
		time.Now(),
	)
	return id, err
}

func UpdateAlertCorrelation(db *sql.DB, containerID string, assetID string, isCorrelated bool, reason string) error {
	query := `
		UPDATE runtime_alerts
		SET asset_id = $1,
			is_correlated = $2,
			correlation_reason = $3
		WHERE container_id = $4
		AND created_at = (SELECT MAX(created_at) FROM runtime_alerts WHERE container_id = $4)
	`
	var assetIDPtr *string
	if assetID != "" {
		assetIDPtr = &assetID
	}
	_, err := db.Exec(query, assetIDPtr, isCorrelated, reason, containerID)
	return err
}

func GetRecentAlerts(db *sql.DB, limit int) ([]normalizer.RuntimeAlert, error) {
	query := `
		SELECT id, asset_id, rule_name, priority, container_id, container_image, is_correlated, correlation_reason, created_at
		FROM runtime_alerts
		ORDER BY created_at DESC
		LIMIT $1
	`
	rows, err := db.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var alerts []normalizer.RuntimeAlert
	for rows.Next() {
		var a normalizer.RuntimeAlert
		var assetID, corrReason sql.NullString
		err := rows.Scan(
			&a.ID,
			&assetID,
			&a.RuleName,
			&a.Priority,
			&a.ContainerID,
			&a.ContainerImage,
			&a.IsCorrelated,
			&corrReason,
			&a.CreatedAt,
		)
		if err != nil {
			return nil, err
		}
		if assetID.Valid {
			a.AssetID = assetID.String
		}
		if corrReason.Valid {
			a.CorrelationReason = corrReason.String
		}
		alerts = append(alerts, a)
	}
	return alerts, nil
}
