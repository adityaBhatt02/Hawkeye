package graph

import (
	"context"

	"github.com/rs/zerolog/log"
)

func CreateSchema(ctx context.Context, client *Client) error {
	queries := []string{
		"CREATE CONSTRAINT asset_id IF NOT EXISTS FOR (a:Asset) REQUIRE a.id IS UNIQUE",
		"CREATE CONSTRAINT vuln_cve IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.cve_id IS UNIQUE",
		"CREATE CONSTRAINT role_arn IF NOT EXISTS FOR (r:IAMRole) REQUIRE r.arn IS UNIQUE",
		"CREATE CONSTRAINT datastore_id IF NOT EXISTS FOR (d:DataStore) REQUIRE d.id IS UNIQUE",
		"CREATE CONSTRAINT internet_id IF NOT EXISTS FOR (i:Internet) REQUIRE i.id IS UNIQUE",
	}

	for _, query := range queries {
		if err := client.RunWrite(ctx, query, nil); err != nil {
			return err
		}
		log.Info().Str("query", query).Msg("Created graph constraint")
	}

	return nil
}
