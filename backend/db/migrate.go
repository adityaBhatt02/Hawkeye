package db

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
)

// Migrate reads schema.sql and executes it against the DB.
func Migrate(db *sql.DB) error {
	b, err := os.ReadFile("db/schema.sql")
	if err != nil {
		return fmt.Errorf("failed to read schema.sql: %w", err)
	}

	statements := strings.Split(string(b), ";")
	for _, stmt := range statements {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		// Skip CREATE DATABASE IF NOT EXISTS because it cannot be run inside a transaction
		// or while connected to the target db in PostgreSQL. It's handled externally or expected to exist.
		if strings.HasPrefix(strings.ToUpper(stmt), "CREATE DATABASE") {
			continue
		}

		_, err := db.Exec(stmt)
		if err != nil {
			return fmt.Errorf("failed to execute statement %q: %w", stmt, err)
		}
	}

	return nil
}
