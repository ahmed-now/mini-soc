package collector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/ahmed-now/mini-soc/internal/parser"
)

const maxIngestBodyBytes = 1 << 20 // 1 MB

type Server struct {
	addr      string
	tlsConfig *tls.Config
	httpSrv   *http.Server
}

func NewServer(addr string, tlsConfig *tls.Config) (*Server, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("collector listen address is empty")
	}
	if tlsConfig == nil {
		return nil, errors.New("tls config cannot be nil")
	}

	s := &Server{
		addr:      addr,
		tlsConfig: tlsConfig,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ingest/process", s.handleIngestProcess)

	s.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return s, nil
}

func extractClientID(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "unknown-client"
	}

	cn := strings.TrimSpace(r.TLS.PeerCertificates[0].Subject.CommonName)
	if cn == "" {
		return "unidentified-cert"
	}

	return cn
}

func recordIngestedProcessEvent(clientID string, event *parser.NormalizedProcessEvent) error {
	if event == nil {
		return errors.New("nil normalized process event")
	}

	log.Printf(
		"collector audit event_type=%s client=%q hostname=%q pid=%d ppid=%d process=%q",
		event.EventType,
		clientID,
		event.Hostname,
		event.Process.PID,
		event.Process.ParentPID,
		event.Process.ProcessName,
	)

	return nil
}

func (s *Server) handleIngestProcess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if r.Body == nil {
		http.Error(w, "empty request body", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	clientID := extractClientID(r)

	limitedReader := io.LimitReader(r.Body, maxIngestBodyBytes+1)
	rawBytes, err := io.ReadAll(limitedReader)
	if err != nil {
		log.Printf("collector failed to read request body from client=%q remote=%s: %v", clientID, r.RemoteAddr, err)
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	if int64(len(rawBytes)) > maxIngestBodyBytes {
		log.Printf(
			"collector rejected oversized payload from client=%q remote=%s bytes=%d limit=%d",
			clientID,
			r.RemoteAddr,
			len(rawBytes),
			maxIngestBodyBytes,
		)
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	event, err := parser.ParseProcessLog(rawBytes, time.Now().UTC())
	if err != nil {
		log.Printf("collector rejected invalid process log from client=%q: %v", clientID, err)
		http.Error(w, fmt.Sprintf("invalid process log: %v", err), http.StatusBadRequest)
		return
	}

	if clientID != "unknown-client" && clientID != "unidentified-cert" &&
		!strings.EqualFold(clientID, strings.TrimSpace(event.Hostname)) {
		log.Printf("collector rejected hostname mismatch: cert_cn=%q event_hostname=%q", clientID, event.Hostname)
		http.Error(w, "client certificate identity does not match event hostname", http.StatusForbidden)
		return
	}

	if err := recordIngestedProcessEvent(clientID, event); err != nil {
		log.Printf(
			"collector failed to record process event from client=%q host=%q pid=%d: %v",
			clientID,
			event.Hostname,
			event.Process.PID,
			err,
		)
		http.Error(w, "failed to process event", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	if err := json.NewEncoder(w).Encode(map[string]any{
		"status":     "accepted",
		"client_id":  clientID,
		"event_type": event.EventType,
		"hostname":   event.BaseEvent.Hostname,
	}); err != nil {
		log.Printf("collector failed to encode response for client=%q: %v", clientID, err)
	}
}

func (s *Server) Start() error {
	return s.httpSrv.ListenAndServeTLS("", "")
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}
