package falco

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"

	"hawkeye/db"
	"hawkeye/graph"
)

func FalcoWebhook(database *sql.DB, hub Broadcaster, graphClient *graph.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		body, err := io.ReadAll(c.Request.Body)
		if err != nil {
			log.Warn().Err(err).Msg("Failed to read falco webhook body")
			c.JSON(http.StatusOK, gin.H{"status": "ok"})
			return
		}

		var alert FalcoAlert
		if err := json.Unmarshal(body, &alert); err != nil {
			log.Warn().Err(err).Msg("Failed to bind falco webhook body")
			c.JSON(http.StatusOK, gin.H{"status": "ok"})
			return
		}

		log.Info().Str("rule", alert.Rule).Msg("Falco alert received")

		_, err = db.SaveAlert(database, alert.Rule, alert.Priority, alert.ContainerID(), alert.ContainerImage(), body)
		if err != nil {
			log.Error().Err(err).Msg("Failed to save falco alert to DB")
			// continue anyway to not fail webhook
		}

		go correlate(contextWithoutCancel(c.Request.Context()), alert, database, hub, graphClient)

		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	}
}

// contextWithoutCancel provides a detached context for the goroutine
type noCancel struct {
	ctx context.Context
}

func (c noCancel) Deadline() (time.Time, bool)       { return time.Time{}, false }
func (c noCancel) Done() <-chan struct{}             { return nil }
func (c noCancel) Err() error                        { return nil }
func (c noCancel) Value(key interface{}) interface{} { return c.ctx.Value(key) }

func contextWithoutCancel(ctx context.Context) context.Context {
	return noCancel{ctx: ctx}
}
