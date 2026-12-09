package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	AgentVersion      = "0.1.0"
	MaxProbeBodyBytes = 64 * 1024 // 64 KiB
	MaxHealthBodySize = 1024
)

type ServerConfig struct {
	ListenAddr   string
	Secret       string
	AgentID      string
	AgentName    string
	ProbeGroup   string
	SupportsIPv6 bool
	SupportsICMP bool
}

type HealthResponse struct {
	OK           bool               `json:"ok"`
	Agent        HealthAgentInfo    `json:"agent"`
	Capabilities HealthCapabilities `json:"capabilities"`
	Version      string             `json:"version"`
}

type HealthAgentInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ProbeGroup string `json:"probeGroup"`
}

type HealthCapabilities struct {
	Tcping bool `json:"tcping"`
	Icmp   bool `json:"icmp"`
	Dns    bool `json:"dns"`
	TlsSni bool `json:"tlsSni"`
	Ipv6   bool `json:"ipv6"`
}

type errorResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func readBoundedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, int, error) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, http.StatusRequestEntityTooLarge, errors.New("request body exceeds maximum allowed size")
		}
		return nil, http.StatusBadRequest, errors.New("failed to read request body")
	}
	return body, 0, nil
}

// NewHandler creates the authenticated HTTP handler serving /v1/health, /health, and /v1/probe.
func NewHandler(cfg ServerConfig, prober *Prober, nonces *NonceStore) http.Handler {
	if prober == nil {
		prober = NewProber(ProberOptions{})
	}
	if nonces == nil {
		nonces = NewNonceStore(DefaultNonceTTL, DefaultMaxNonceEntries)
	}
	if cfg.AgentID == "" {
		cfg.AgentID = "self-hosted-agent"
	}
	if cfg.AgentName == "" {
		cfg.AgentName = cfg.AgentID
	}
	if cfg.ProbeGroup == "" {
		cfg.ProbeGroup = "other"
	}

	meta := AgentMeta{
		ID:         cfg.AgentID,
		Name:       cfg.AgentName,
		ProbeGroup: cfg.ProbeGroup,
	}

	handleHealth := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, errorResponse{OK: false, Error: "method not allowed"})
			return
		}
		body, status, err := readBoundedBody(w, r, MaxHealthBodySize)
		if err != nil {
			writeJSON(w, status, errorResponse{OK: false, Error: err.Error()})
			return
		}
		if len(body) > 0 {
			writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "health endpoint does not accept a request body"})
			return
		}
		if err := AuthenticateRequest(cfg.Secret, nonces, r, nil); err != nil {
			writeJSON(w, http.StatusUnauthorized, errorResponse{OK: false, Error: "unauthorized"})
			return
		}

		writeJSON(w, http.StatusOK, HealthResponse{
			OK: true,
			Agent: HealthAgentInfo{
				ID:         cfg.AgentID,
				Name:       cfg.AgentName,
				ProbeGroup: cfg.ProbeGroup,
			},
			Capabilities: HealthCapabilities{
				Tcping: true,
				Icmp:   cfg.SupportsICMP,
				Dns:    true,
				TlsSni: true,
				Ipv6:   cfg.SupportsIPv6,
			},
			Version: AgentVersion,
		})
	}

	handleProbe := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, errorResponse{OK: false, Error: "method not allowed"})
			return
		}
		body, status, err := readBoundedBody(w, r, MaxProbeBodyBytes)
		if err != nil {
			writeJSON(w, status, errorResponse{OK: false, Error: err.Error()})
			return
		}
		if err := AuthenticateRequest(cfg.Secret, nonces, r, body); err != nil {
			writeJSON(w, http.StatusUnauthorized, errorResponse{OK: false, Error: "unauthorized"})
			return
		}

		var req ProbeRequest
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "invalid JSON request body"})
			return
		}
		if len(req.Targets) < 1 || len(req.Targets) > MaxTargetsPerRequest {
			writeJSON(w, http.StatusBadRequest, errorResponse{
				OK:    false,
				Error: "targets must contain between 1 and 10 items",
			})
			return
		}

		observations := prober.ProbeBatch(r.Context(), meta, req.Targets)
		writeJSON(w, http.StatusOK, ProbeResponse{
			OK:           true,
			AgentID:      cfg.AgentID,
			Observations: observations,
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", handleHealth)
	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/v1/probe", handleProbe)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, errorResponse{OK: false, Error: "not found"})
	})
	return mux
}

func envBool(key string, fallback bool) bool {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func loadConfigFromEnv() ServerConfig {
	listenAddr := strings.TrimSpace(os.Getenv("PROBE_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = ":8080"
	}
	agentID := strings.TrimSpace(os.Getenv("PROBE_AGENT_ID"))
	if agentID == "" {
		if host, err := os.Hostname(); err == nil && host != "" {
			agentID = host
		} else {
			agentID = "self-hosted-agent"
		}
	}
	agentName := strings.TrimSpace(os.Getenv("PROBE_AGENT_NAME"))
	if agentName == "" {
		agentName = agentID
	}
	probeGroup := strings.TrimSpace(os.Getenv("PROBE_GROUP"))
	if probeGroup == "" {
		probeGroup = "other"
	}
	return ServerConfig{
		ListenAddr:   listenAddr,
		Secret:       os.Getenv("PROBE_SECRET"),
		AgentID:      agentID,
		AgentName:    agentName,
		ProbeGroup:   probeGroup,
		SupportsIPv6: envBool("PROBE_SUPPORTS_IPV6", false),
		SupportsICMP: envBool("PROBE_SUPPORTS_ICMP", false),
	}
}

func main() {
	cfg := loadConfigFromEnv()
	if strings.TrimSpace(cfg.Secret) == "" {
		log.Fatal("PROBE_SECRET environment variable is required")
	}

	prober := NewProber(ProberOptions{})
	nonces := NewNonceStore(DefaultNonceTTL, DefaultMaxNonceEntries)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           NewHandler(cfg, prober, nonces),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("nodecheck probe-agent v%s listening on %s (id=%s group=%s)", AgentVersion, cfg.ListenAddr, cfg.AgentID, cfg.ProbeGroup)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("server error: %v", err)
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("shutdown error: %v", err)
		}
	}
}
