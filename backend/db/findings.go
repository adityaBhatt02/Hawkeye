package db

import (
	"database/sql"
	"hawkeye/normalizer"
)

func UpsertFinding(db *sql.DB, finding normalizer.Finding) error {
	query := `
		INSERT INTO findings (
			id, asset_id, type, severity, title, description, fix,
			cve_id, package, installed_version, fixed_version, cvss, has_exploit,
			secret_type, env_var_name, is_valid, created_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12, $13,
			$14, $15, $16, $17
		)
		ON CONFLICT (id) DO NOTHING
	`

	_, err := db.Exec(query,
		finding.ID,
		finding.AssetID,
		finding.Type,
		finding.Severity,
		finding.Title,
		finding.Description,
		finding.Fix,
		finding.CVEID,
		finding.Package,
		finding.InstalledVersion,
		finding.FixedVersion,
		finding.CVSS,
		finding.HasExploit,
		finding.SecretType,
		finding.EnvVarName,
		finding.IsValid,
		finding.CreatedAt,
	)

	return err
}

func GetFindingsByAsset(db *sql.DB, assetID string) ([]normalizer.Finding, error) {
	query := `SELECT id, asset_id, type, severity, title, description, fix, cve_id, package, installed_version, fixed_version, cvss, has_exploit, secret_type, env_var_name, is_valid, created_at FROM findings WHERE asset_id = $1`
	rows, err := db.Query(query, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []normalizer.Finding
	for rows.Next() {
		var f normalizer.Finding
		if err := rows.Scan(&f.ID, &f.AssetID, &f.Type, &f.Severity, &f.Title, &f.Description, &f.Fix, &f.CVEID, &f.Package, &f.InstalledVersion, &f.FixedVersion, &f.CVSS, &f.HasExploit, &f.SecretType, &f.EnvVarName, &f.IsValid, &f.CreatedAt); err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}
	return findings, nil
}

func GetAllFindings(db *sql.DB) ([]normalizer.Finding, error) {
	query := `
		SELECT id, asset_id, type, severity, title, description, fix, cve_id, package, installed_version, fixed_version, cvss, has_exploit, secret_type, env_var_name, is_valid, created_at 
		FROM findings 
		ORDER BY 
		CASE severity 
			WHEN 'CRITICAL' THEN 1
			WHEN 'HIGH' THEN 2  
			WHEN 'MEDIUM' THEN 3
			WHEN 'LOW' THEN 4
			ELSE 5
		END, created_at DESC
	`
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []normalizer.Finding
	for rows.Next() {
		var f normalizer.Finding
		var fix, cveID, pkg, installedVer, fixedVer, secType, envVarName sql.NullString
		
		if err := rows.Scan(&f.ID, &f.AssetID, &f.Type, &f.Severity, &f.Title, &f.Description, &fix, &cveID, &pkg, &installedVer, &fixedVer, &f.CVSS, &f.HasExploit, &secType, &envVarName, &f.IsValid, &f.CreatedAt); err != nil {
			return nil, err
		}
		if fix.Valid { f.Fix = fix.String }
		if cveID.Valid { f.CVEID = cveID.String }
		if pkg.Valid { f.Package = pkg.String }
		if installedVer.Valid { f.InstalledVersion = installedVer.String }
		if fixedVer.Valid { f.FixedVersion = fixedVer.String }
		if secType.Valid { f.SecretType = secType.String }
		if envVarName.Valid { f.EnvVarName = envVarName.String }
		
		findings = append(findings, f)
	}
	return findings, nil
}
