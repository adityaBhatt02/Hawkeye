package api

import (
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"

	"sync"

	"hawkeye/collector"
	"hawkeye/db"
	"hawkeye/graph"
	"hawkeye/normalizer"
	"hawkeye/scanner"
)

type AWSCredentials struct {
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
	Region    string `json:"region"`
}

func CollectAWS(database *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		var creds AWSCredentials
		if err := c.ShouldBindJSON(&creds); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}

		if creds.AccessKey == "" || creds.SecretKey == "" || creds.Region == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "access_key, secret_key, and region are required"})
			return
		}

		awsCollector, err := collector.NewAWSCollector(creds.AccessKey, creds.SecretKey, creds.Region)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
			return
		}

		rawContainers, err := awsCollector.CollectAll(c.Request.Context())
		if err != nil {
			log.Error().Err(err).Msg("failed to collect from AWS")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to collect from AWS"})
			return
		}

		accountID := awsCollector.AccountID()
		for _, raw := range rawContainers {
			asset := normalizer.MapECSContainer(raw, accountID)
			if err := db.UpsertAsset(database, &asset); err != nil {
				log.Error().Err(err).Str("native_id", asset.NativeID).Msg("failed to upsert asset")
			}
		}

		c.JSON(http.StatusOK, gin.H{
			"message":    "collection complete",
			"count":      len(rawContainers),
			"account_id": accountID,
		})
	}
}

type ScanRequest struct {
	AWS AWSCredentials `json:"aws"`
}

func RunScan(database *sql.DB, graphClient *graph.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req ScanRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}

		creds := req.AWS
		if creds.AccessKey == "" || creds.SecretKey == "" || creds.Region == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "aws access_key, secret_key, and region are required"})
			return
		}

		awsCollector, err := collector.NewAWSCollector(creds.AccessKey, creds.SecretKey, creds.Region)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
			return
		}

		rawContainers, err := awsCollector.CollectAll(c.Request.Context())
		if err != nil {
			log.Error().Err(err).Msg("failed to collect from AWS")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to collect from AWS"})
			return
		}

		accountID := awsCollector.AccountID()
		var assets []normalizer.UnifiedAsset
		for _, raw := range rawContainers {
			asset := normalizer.MapECSContainer(raw, accountID)
			if err := db.UpsertAsset(database, &asset); err != nil {
				log.Error().Err(err).Str("native_id", asset.NativeID).Msg("failed to upsert asset")
			}
			assets = append(assets, asset)
		}

		var mainWg sync.WaitGroup
		for _, asset := range assets {
			mainWg.Add(1)
			go func(a normalizer.UnifiedAsset) {
				defer mainWg.Done()
				var wg sync.WaitGroup
				wg.Add(4)

				ctx := c.Request.Context()

				go func() {
					defer wg.Done()
					findings, err := scanner.ScanImage(ctx, a, creds.AccessKey, creds.SecretKey, creds.Region)
					if err != nil {
						log.Error().Err(err).Str("asset", a.Name).Msg("ScanImage failed")
					}
					for _, f := range findings {
						db.UpsertFinding(database, f)
					}
				}()

				go func() {
					defer wg.Done()
					findings := scanner.ScanSecrets(a)
					for _, f := range findings {
						db.UpsertFinding(database, f)
					}
				}()

				go func() {
					defer wg.Done()
					_, findings, err := scanner.AnalyzeIAM(ctx, a, creds.AccessKey, creds.SecretKey, creds.Region)
					if err != nil {
						log.Error().Err(err).Str("asset", a.Name).Msg("AnalyzeIAM failed")
					}
					for _, f := range findings {
						db.UpsertFinding(database, f)
					}
				}()

				go func() {
					defer wg.Done()
					findings, err := scanner.ScanNetwork(ctx, a, creds.AccessKey, creds.SecretKey, creds.Region)
					if err != nil {
						log.Error().Err(err).Str("asset", a.Name).Msg("ScanNetwork failed")
					}
					for _, f := range findings {
						db.UpsertFinding(database, f)
					}
				}()

				wg.Wait()
			}(asset)
		}
		mainWg.Wait()

		allFindings, err := db.GetAllFindings(database)
		if err != nil {
			log.Error().Err(err).Msg("failed to get findings")
		}

		// Build Neo4j Graph
		err = graph.BuildGraph(c.Request.Context(), graphClient, database)
		if err != nil {
			log.Error().Err(err).Msg("failed to build graph")
		}

		// Find Attack Paths
		attackPaths, err := graph.FindAttackPaths(c.Request.Context(), graphClient)
		if err != nil {
			log.Error().Err(err).Msg("failed to find attack paths")
		}

		summary := normalizer.Summary{
			TotalAssets:      len(assets),
			TotalFindings:    len(allFindings),
			CriticalFindings: 0,
			HighFindings:     0,
			AttackPathsFound: len(attackPaths),
		}

		for _, f := range allFindings {
			if f.Severity == normalizer.SeverityCritical {
				summary.CriticalFindings++
			} else if f.Severity == normalizer.SeverityHigh {
				summary.HighFindings++
			}
		}

		res := normalizer.ScanResult{
			Assets:      assets,
			Findings:    allFindings,
			AttackPaths: attackPaths,
			Summary:     summary,
		}

		c.JSON(http.StatusOK, res)
	}
}

func GetAttackPaths(graphClient *graph.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		attackPaths, err := graph.FindAttackPaths(c.Request.Context(), graphClient)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to find attack paths"})
			return
		}
		c.JSON(http.StatusOK, attackPaths)
	}
}

func GetFindings(database *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		allFindings, err := db.GetAllFindings(database)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to get findings"})
			return
		}
		c.JSON(http.StatusOK, allFindings)
	}
}

func GetAlerts(database *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		alerts, err := db.GetRecentAlerts(database, 50)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to get alerts"})
			return
		}
		c.JSON(http.StatusOK, alerts)
	}
}
