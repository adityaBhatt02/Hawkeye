package config

import (
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
)

type Config struct {
	Port          string
	DatabaseURL   string
	Neo4jURI      string
	Neo4jUser     string
	Neo4jPassword string
	LogLevel      string
}

// Load loads environment variables using viper and returns a *Config.
func Load() *Config {
	viper.AutomaticEnv()

	viper.SetDefault("PORT", "8080")
	viper.SetDefault("LOG_LEVEL", "debug")

	config := &Config{
		Port:          viper.GetString("PORT"),
		DatabaseURL:   viper.GetString("DATABASE_URL"),
		Neo4jURI:      viper.GetString("NEO4J_URI"),
		Neo4jUser:     viper.GetString("NEO4J_USER"),
		Neo4jPassword: viper.GetString("NEO4J_PASSWORD"),
		LogLevel:      viper.GetString("LOG_LEVEL"),
	}

	if config.DatabaseURL == "" {
		log.Fatal().Msg("missing required env var: DATABASE_URL")
	}
	if config.Neo4jURI == "" {
		log.Fatal().Msg("missing required env var: NEO4J_URI")
	}

	return config
}
