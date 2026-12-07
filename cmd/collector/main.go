package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ahmed-now/mini-soc/internal/collector"
)

type collectorConfig struct {
	ListenAddr string
	CertFile   string
	KeyFile    string
	CAFile     string
}

func getEnvOrDefault(key, fallback string) string {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	return val
}

func loadCollectorConfig() (collectorConfig, error) {
	cfg := collectorConfig{
		ListenAddr: getEnvOrDefault("COLLECTOR_LISTEN_ADDR", ":8443"),
		CertFile:   getEnvOrDefault("COLLECTOR_TLS_CERT", "certs/server.crt"),
		KeyFile:    getEnvOrDefault("COLLECTOR_TLS_KEY", "certs/server.key"),
		CAFile:     getEnvOrDefault("COLLECTOR_CA_CERT", "certs/ca.crt"),
	}

	if cfg.ListenAddr == "" {
		return collectorConfig{}, errors.New("listen address cannot be empty")
	}

	return cfg, nil
}

func runCollector(cfg collectorConfig) error {
	tlsCfg, err := collector.NewServerTLSConfig(cfg.CertFile, cfg.KeyFile, cfg.CAFile)
	if err != nil {
		return fmt.Errorf("tls setup failed: %w", err)
	}

	srv, err := collector.NewServer(cfg.ListenAddr, tlsCfg)
	if err != nil {
		return fmt.Errorf("collector server init failed: %w", err)
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("collector listening with mTLS on %s", cfg.ListenAddr)
		if startErr := srv.Start(); startErr != nil && !errors.Is(startErr, http.ErrServerClosed) {
			errCh <- startErr
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case runErr := <-errCh:
		if runErr != nil {
			return fmt.Errorf("collector server error: %w", runErr)
		}
		return nil
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down collector...", sig)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown failed: %w", err)
		}
		return nil
	}
}

func main() {
	cfg, err := loadCollectorConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	if err := runCollector(cfg); err != nil {
		log.Fatalf("collector stopped with error: %v", err)
	}
}
