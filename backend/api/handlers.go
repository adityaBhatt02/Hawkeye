package api

import (
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"

	"hawkeye/collector"
	"hawkeye/db"
	"hawkeye/normalizer"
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
			if err := db.UpsertAsset(database, asset); err != nil {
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
