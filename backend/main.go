package main

import (
	"context"
	"database/sql"
	"strings"

	_ "github.com/lib/pq"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/rs/zerolog/log"

	"hawkeye/api"
	"hawkeye/config"
	"hawkeye/db"
	"hawkeye/graph"
)

func main() {
	cfg := config.Load()
	log.Info().Msg("Starting Hawkeye backend...")

	// Connect PostgreSQL
	dbURL := cfg.DatabaseURL
	if !strings.Contains(dbURL, "sslmode=disable") {
		if strings.Contains(dbURL, "?") {
			dbURL += "&sslmode=disable"
		} else {
			dbURL += "?sslmode=disable"
		}
	}
	postgresDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to open postgres connection")
	}
	defer postgresDB.Close()

	if err := postgresDB.Ping(); err != nil {
		log.Fatal().Err(err).Msg("Failed to ping postgres")
	}
	log.Info().Msg("PostgreSQL connected")

	// Run Migrations
	if err := db.Migrate(postgresDB); err != nil {
		log.Fatal().Err(err).Msg("Failed to run db migrations")
	}
	log.Info().Msg("PostgreSQL migrations applied")

	// Connect Neo4j
	auth := neo4j.BasicAuth(cfg.Neo4jUser, cfg.Neo4jPassword, "")
	driver, err := neo4j.NewDriverWithContext(cfg.Neo4jURI, auth)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to create neo4j driver")
	}
	defer driver.Close(context.Background())

	if err := driver.VerifyConnectivity(context.Background()); err != nil {
		log.Fatal().Err(err).Msg("Failed to verify neo4j connectivity")
	}
	log.Info().Msg("Neo4j connected")

	// Initialize Graph Client and Schema
	graphClient, err := graph.NewClient(cfg.Neo4jURI, cfg.Neo4jUser, cfg.Neo4jPassword)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to create graph client")
	}

	if err := graph.CreateSchema(context.Background(), graphClient); err != nil {
		log.Fatal().Err(err).Msg("Failed to create neo4j schema")
	}
	log.Info().Msg("Neo4j schema created")

	// Initialize WebSocket Hub
	hub := api.NewWSHub()
	go hub.Run()

	// Initialize router using api package
	router := api.SetupRouter(postgresDB, driver, graphClient, hub)

	// Start Server
	log.Info().Msgf("Server listening on port %s", cfg.Port)
	if err := router.Run(":" + cfg.Port); err != nil {
		log.Fatal().Err(err).Msg("Failed to start server")
	}
}
