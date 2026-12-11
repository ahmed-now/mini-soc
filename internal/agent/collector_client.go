package agent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type ClientConfig struct {
	EndpointURL    string
	ClientCertFile string
	ClientKeyFile  string
	CACertFile     string
	RequestTimeout time.Duration
}

type CollectorClient struct {
	endpointURL string
	httpClient  *http.Client
}

func buildAgentTLSConfig(cfg ClientConfig) (*tls.Config, error) {
	if strings.TrimSpace(cfg.ClientCertFile) == "" || strings.TrimSpace(cfg.ClientKeyFile) == "" {
		return nil, errors.New("agent client certificate or key path is empty")
	}
	if strings.TrimSpace(cfg.CACertFile) == "" {
		return nil, errors.New("ca certificate path is empty")
	}

	clientCert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load agent client key pair: %w", err)
	}

	caPEM, err := os.ReadFile(cfg.CACertFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to append CA certificate to root pool")
	}

	return &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      rootCAs,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

func NewCollectorClient(cfg ClientConfig) (*CollectorClient, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.EndpointURL), "/")
	if baseURL == "" {
		return nil, errors.New("collector endpoint URL cannot be empty")
	}

	tlsCfg, err := buildAgentTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	transport := &http.Transport{
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     60 * time.Second,
	}

	return &CollectorClient{
		endpointURL: baseURL,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}, nil
}

func (c *CollectorClient) SendProcessEvent(rawJSON []byte) error {
	if len(rawJSON) == 0 {
		return errors.New("empty process event payload")
	}

	url := c.endpointURL + "/ingest/process"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(rawJSON))
	if err != nil {
		return fmt.Errorf("failed to build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send event to collector: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("collector rejected event (status %d): %s", resp.StatusCode, strings.TrimSpace(string(bodySnippet)))
	}

	return nil
}
