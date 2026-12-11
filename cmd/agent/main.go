package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ahmed-now/mini-soc/internal/agent"
	"github.com/ahmed-now/mini-soc/internal/agent/collectors"
)

type agentConfig struct {
	CollectorURL   string
	ClientCertFile string
	ClientKeyFile  string
	CACertFile     string
	Hostname       string
	PollInterval   time.Duration
	MaxProcs       int
	RequestTimeout time.Duration
}

func getEnvOrDefault(key, fallback string) string {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	return val
}

func loadAgentConfig() (agentConfig, error) {
	hostName := getEnvOrDefault("AGENT_HOSTNAME", "")
	if hostName == "" {
		detectedHost, err := os.Hostname()
		if err != nil || strings.TrimSpace(detectedHost) == "" {
			hostName = "unknown-host"
		} else {
			hostName = strings.TrimSpace(detectedHost)
		}
	}

	pollInterval := 15 * time.Second
	if rawInterval := getEnvOrDefault("AGENT_POLL_INTERVAL", ""); rawInterval != "" {
		parsed, err := time.ParseDuration(rawInterval)
		if err != nil || parsed <= 0 {
			return agentConfig{}, errors.New("invalid AGENT_POLL_INTERVAL duration")
		}
		pollInterval = parsed
	}

	reqTimeout := 10 * time.Second
	if rawTimeout := getEnvOrDefault("AGENT_REQUEST_TIMEOUT", ""); rawTimeout != "" {
		parsed, err := time.ParseDuration(rawTimeout)
		if err != nil || parsed <= 0 {
			return agentConfig{}, errors.New("invalid AGENT_REQUEST_TIMEOUT duration")
		}
		reqTimeout = parsed
	}

	maxProcs := 256
	if rawMax := getEnvOrDefault("AGENT_MAX_PROCS", ""); rawMax != "" {
		parsed, err := strconv.Atoi(rawMax)
		if err != nil || parsed <= 0 {
			return agentConfig{}, errors.New("invalid AGENT_MAX_PROCS integer")
		}
		maxProcs = parsed
	}

	return agentConfig{
		CollectorURL:   getEnvOrDefault("AGENT_COLLECTOR_URL", "https://localhost:8443"),
		ClientCertFile: getEnvOrDefault("AGENT_TLS_CERT", "certs/agent.crt"),
		ClientKeyFile:  getEnvOrDefault("AGENT_TLS_KEY", "certs/agent.key"),
		CACertFile:     getEnvOrDefault("AGENT_CA_CERT", "certs/ca.crt"),
		Hostname:       hostName,
		PollInterval:   pollInterval,
		MaxProcs:       maxProcs,
		RequestTimeout: reqTimeout,
	}, nil
}

func collectAndSendOnce(cfg agentConfig, client *agent.CollectorClient) {
	snapshots, err := collectors.CollectProcessSnapshots(cfg.Hostname, cfg.MaxProcs)
	if err != nil {
		log.Printf("process collection error: %v", err)
		return
	}

	sentCount := 0
	failedCount := 0

	for _, rawEvent := range snapshots {
		if sendErr := client.SendProcessEvent(rawEvent); sendErr != nil {
			failedCount++
			continue
		}
		sentCount++
	}

	log.Printf("process cycle complete: sent=%d failed=%d", sentCount, failedCount)
}

func runAgent(cfg agentConfig) error {
	client, err := agent.NewCollectorClient(agent.ClientConfig{
		EndpointURL:    cfg.CollectorURL,
		ClientCertFile: cfg.ClientCertFile,
		ClientKeyFile:  cfg.ClientKeyFile,
		CACertFile:     cfg.CACertFile,
		RequestTimeout: cfg.RequestTimeout,
	})
	if err != nil {
		return fmt.Errorf("failed to initialize collector client: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("agent started on host=%s targeting %s every %s", cfg.Hostname, cfg.CollectorURL, cfg.PollInterval)

	collectAndSendOnce(cfg, client)

	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("shutdown signal received, stopping agent...")
			return nil
		case <-ticker.C:
			collectAndSendOnce(cfg, client)
		}
	}
}

func main() {
	cfg, err := loadAgentConfig()
	if err != nil {
		log.Fatalf("agent config error: %v", err)
	}

	if err := runAgent(cfg); err != nil {
		log.Fatalf("agent stopped with error: %v", err)
	}
}

