package agent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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

func validateHTTPSURL(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("collector endpoint URL cannot be empty")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid collector endpoint URL: %w", err)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return "", fmt.Errorf("collector endpoint must use https scheme, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", errors.New("collector endpoint URL must include a host")
	}

	return strings.TrimRight(trimmed, "/"), nil
}

func NewCollectorClient(cfg ClientConfig) (*CollectorClient, error) {
	cleanEndpoint, err := validateHTTPSURL(cfg.EndpointURL)
	if err != nil {
		return nil, err
	}

	cert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load client mTLS keypair: %w", err)
	}

	caPEM, err := os.ReadFile(cfg.CACertFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to append CA certificate to pool")
	}

	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		MinVersion:   tls.VersionTLS13,
	}

	transport := &http.Transport{
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
	}

	httpClient := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("refusing redirect to non-HTTPS URL")
			}
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}

	return &CollectorClient{
		endpointURL: cleanEndpoint,
		httpClient:  httpClient,
	}, nil
}

func (c *CollectorClient) SendProcessEvent(rawJSON []byte) error {
	if len(rawJSON) == 0 {
		return errors.New("empty process event payload")
	}

	cleanBase, err := validateHTTPSURL(c.endpointURL)
	if err != nil {
		return err
	}

	targetURL := cleanBase + "/ingest/process"
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(rawJSON))
	if err != nil {
		return fmt.Errorf("failed to build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send process event: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("collector returned unexpected status: %s", resp.Status)
	}

	return nil
}
