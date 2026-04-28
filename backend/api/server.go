package api

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"

	"hawkeye/falco"
	"hawkeye/graph"
)

func SetupRouter(database *sql.DB, driver neo4j.DriverWithContext, graphClient *graph.Client, hub *WSHub) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	router := gin.Default()
	router.Use(cors.Default())

	router.GET("/health", func(c *gin.Context) {
		pgStatus := "ok"
		if err := database.Ping(); err != nil {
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

	router.POST("/api/collect/aws", CollectAWS(database))
	router.POST("/api/scan", RunScan(database, graphClient))
	router.GET("/api/findings", GetFindings(database))
	router.GET("/api/attack-paths", GetAttackPaths(graphClient))
	router.POST("/api/falco/webhook", falco.FalcoWebhook(database, hub, graphClient))
	router.GET("/api/ws", WSHandler(hub, database))
	router.GET("/api/alerts", GetAlerts(database))

	return router
}
