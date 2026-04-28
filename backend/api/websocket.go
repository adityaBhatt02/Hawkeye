package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"

	"hawkeye/db"
)

type WSHub struct {
	clients    map[*websocket.Conn]bool
	broadcast  chan any
	register   chan *websocket.Conn
	unregister chan *websocket.Conn
	mu         sync.RWMutex
}

func NewWSHub() *WSHub {
	return &WSHub{
		clients:    make(map[*websocket.Conn]bool),
		broadcast:  make(chan any, 100),
		register:   make(chan *websocket.Conn),
		unregister: make(chan *websocket.Conn),
	}
}

func (h *WSHub) Run() {
	for {
		select {
		case conn := <-h.register:
			h.mu.Lock()
			h.clients[conn] = true
			h.mu.Unlock()
			log.Info().Msg("WebSocket client connected")

		case conn := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[conn]; ok {
				delete(h.clients, conn)
				conn.Close()
				log.Info().Msg("WebSocket client disconnected")
			}
			h.mu.Unlock()

		case alert := <-h.broadcast:
			alertJSON, err := json.Marshal(alert)
			if err != nil {
				log.Error().Err(err).Msg("Failed to marshal broadcast alert")
				continue
			}
			h.mu.RLock()
			for conn := range h.clients {
				err := conn.WriteMessage(websocket.TextMessage, alertJSON)
				if err != nil {
					h.unregister <- conn
				}
			}
			h.mu.RUnlock()
		}
	}
}

func (h *WSHub) Broadcast(alert any) {
	h.broadcast <- alert
}

func WSHandler(hub *WSHub, database *sql.DB) gin.HandlerFunc {
	upgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			return true
		},
	}

	return func(c *gin.Context) {
		conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
		if err != nil {
			log.Error().Err(err).Msg("Failed to upgrade websocket")
			return
		}

		hub.register <- conn

		// Send last 20 alerts immediately
		alerts, err := db.GetRecentAlerts(database, 20)
		if err == nil {
			for i := len(alerts) - 1; i >= 0; i-- { // send oldest first so newest is at bottom
				alertJSON, _ := json.Marshal(alerts[i])
				conn.WriteMessage(websocket.TextMessage, alertJSON)
			}
		} else {
			log.Error().Err(err).Msg("Failed to get recent alerts for websocket init")
		}

		// Keep connection alive
		go func() {
			defer func() {
				hub.unregister <- conn
			}()
			for {
				_, _, err := conn.ReadMessage()
				if err != nil {
					return
				}
			}
		}()
	}
}
