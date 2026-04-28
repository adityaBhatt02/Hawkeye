package db

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"hawkeye/normalizer"
)

func UpsertAsset(db *sql.DB, asset *normalizer.UnifiedAsset) error {
	rawDataJSON, err := json.Marshal(asset.RawData)
	if err != nil {
		return fmt.Errorf("failed to marshal raw_data: %w", err)
	}

	query := `
		INSERT INTO assets (
			id, native_id, cloud, account_id, region, name, type, sub_type,
			is_public, is_running, image, attached_role_arn, risk_score, raw_data, collected_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8,
			$9, $10, $11, $12, $13, $14, $15
		)
		ON CONFLICT (native_id) DO UPDATE SET
			name = EXCLUDED.name,
			is_public = EXCLUDED.is_public,
			is_running = EXCLUDED.is_running,
			image = EXCLUDED.image,
			risk_score = EXCLUDED.risk_score,
			raw_data = EXCLUDED.raw_data,
			updated_at = NOW()
		RETURNING id
	`

	var returnedID string
	err = db.QueryRow(query,
		asset.ID,
		asset.NativeID,
		asset.Cloud,
		asset.AccountID,
		asset.Region,
		asset.Name,
		asset.Type,
		asset.SubType,
		asset.IsPublic,
		asset.IsRunning,
		asset.Image,
		asset.AttachedRoleARN,
		asset.RiskScore,
		rawDataJSON,
		asset.CollectedAt,
	).Scan(&returnedID)

	if err == nil {
		asset.ID = returnedID
	}

	return err
}

func GetAllAssets(db *sql.DB) ([]normalizer.UnifiedAsset, error) {
	query := `
		SELECT
			id, native_id, cloud, account_id, region, name, type, sub_type,
			is_public, is_running, image, attached_role_arn, risk_score, raw_data, collected_at
		FROM assets
	`
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var assets []normalizer.UnifiedAsset
	for rows.Next() {
		var a normalizer.UnifiedAsset
		var rawDataJSON []byte
		err := rows.Scan(
			&a.ID, &a.NativeID, &a.Cloud, &a.AccountID, &a.Region, &a.Name, &a.Type, &a.SubType,
			&a.IsPublic, &a.IsRunning, &a.Image, &a.AttachedRoleARN, &a.RiskScore, &rawDataJSON, &a.CollectedAt,
		)
		if err != nil {
			return nil, err
		}
		if len(rawDataJSON) > 0 {
			json.Unmarshal(rawDataJSON, &a.RawData)
		}
		assets = append(assets, a)
	}

	return assets, nil
}
