package main

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	_ "github.com/lib/pq"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/rs/zerolog/log"

	"hawkeye/config"
	"hawkeye/db"
)

func main() {
	cfg := config.Load()
	log.Info().Msg("Starting Hawkeye backend...")

	// Connect PostgreSQL
	postgresDB, err := sql.Open("postgres", cfg.DatabaseURL)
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

	// Initialize Gin router
	gin.SetMode(gin.ReleaseMode)
	router := gin.Default()

	// Add CORS middleware
	router.Use(cors.Default())

	// Register GET /health handler
	router.GET("/health", func(c *gin.Context) {
		pgStatus := "ok"
		if err := postgresDB.Ping(); err != nil {
			pgStatus = "down"
		}

		neoStatus := "ok"
		if err := driver.VerifyConnectivity(context.Background()); err != nil {
			neoStatus = "down"
		}

		status := "ok"
		if pgStatus != "ok" || neoStatus != "ok" {
			status = "error"
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"status":   status,
				"postgres": pgStatus,
				"neo4j":    neoStatus,
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"status":   status,
			"postgres": pgStatus,
			"neo4j":    neoStatus,
		})
	})

	// Start Server
	log.Info().Msgf("Server listening on port %s", cfg.Port)
	if err := router.Run(":" + cfg.Port); err != nil {
		log.Fatal().Err(err).Msg("Failed to start server")
	}
}
