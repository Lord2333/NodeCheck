package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthAndSsrfGuard(t *testing.T) {
	if err := VerifyHMAC("secret", time.Now().Add(-90*time.Second).Unix(), "n1", []byte("{}"), "bad"); err == nil {
		t.Fatal("expected expired timestamp rejection")
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "fe80::1"} {
		if err := AssertPublicIP(net.ParseIP(ip)); err == nil {
			t.Fatalf("expected private IP %s to be blocked", ip)
		}
	}

	// Extended HMAC edge cases
	now := time.Now().Unix()
	body := []byte(`{"targets":[]}`)
	sig := ComputeHMAC("super-secret", now, "nonce-123", body)
	if err := VerifyHMAC("super-secret", now, "nonce-123", body, sig); err != nil {
		t.Fatalf("expected valid HMAC to pass, got: %v", err)
	}
	if err := VerifyHMAC("super-secret", now+90, "nonce-123", body, ComputeHMAC("super-secret", now+90, "nonce-123", body)); err == nil {
		t.Fatal("expected future skewed timestamp (+90s) rejection")
	}
	if err := VerifyHMAC("super-secret", now, "nonce-123", []byte(`{"targets":[1]}`), sig); err == nil {
		t.Fatal("expected tampered body rejection")
	}
	if err := VerifyHMAC("wrong-secret", now, "nonce-123", body, sig); err == nil {
		t.Fatal("expected wrong secret rejection")
	}
	if err := VerifyHMAC("", now, "nonce-123", body, sig); err == nil {
		t.Fatal("expected empty secret rejection")
	}
	if err := VerifyHMAC("super-secret", now, "", body, ComputeHMAC("super-secret", now, "", body)); err == nil {
		t.Fatal("expected empty nonce rejection")
	}

	// Nonce replay cache tests (TTL + bounded maxEntries)
	curTime := time.Unix(1_700_000_000, 0)
	store := NewNonceStore(120*time.Second, 3)
	store.nowFn = func() time.Time { return curTime }

	if err := store.CheckAndRemember("n-a"); err != nil {
		t.Fatalf("first nonce should pass: %v", err)
	}
	if err := store.CheckAndRemember("n-a"); err == nil {
		t.Fatal("replayed nonce within TTL must be rejected")
	}
	if err := store.CheckAndRemember("n-b"); err != nil {
		t.Fatalf("second nonce should pass: %v", err)
	}
	if err := store.CheckAndRemember("n-c"); err != nil {
		t.Fatalf("third nonce should pass: %v", err)
	}
	// Exceeding maxEntries must remain bounded without panic
	if err := store.CheckAndRemember("n-d"); err != nil {
		t.Fatalf("fourth nonce with eviction should pass: %v", err)
	}
	// Advance past TTL -> previously remembered nonce expires cleanly
	curTime = curTime.Add(121 * time.Second)
	if err := store.CheckAndRemember("n-d"); err != nil {
		t.Fatalf("expired nonce should be accepted after TTL: %v", err)
	}

	// Extended SSRF IP guard tests (private IPv4, CGNAT, multicast, reserved, IPv6, IPv4-mapped IPv6, NAT64, 6to4)
	if err := AssertPublicIP(nil); err == nil {
		t.Fatal("expected nil IP to be blocked")
	}
	blockedIPs := []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.255.255.1",
		"100.64.0.1",
		"100.127.255.254",
		"127.0.0.1",
		"127.255.255.254",
		"169.254.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"172.31.255.254",
		"192.0.0.1",
		"192.168.0.1",
		"198.18.0.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"fc00::1",
		"fd12:3456:789a::1",
		"fe80::1",
		"fec0::1",
		"ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:100.64.0.1",
		"::ffff:192.168.1.10",
		"64:ff9b::127.0.0.1",
		"2002:7f00:0001::1",
	}
	for _, raw := range blockedIPs {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("test bug: failed to parse IP %s", raw)
		}
		if err := AssertPublicIP(ip); err == nil {
			t.Fatalf("expected non-public IP %s to be blocked", raw)
		}
	}

	allowedIPs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"203.0.113.10",
		"2606:4700:4700::1111",
		"::ffff:1.1.1.1",
	}
	for _, raw := range allowedIPs {
		ip := net.ParseIP(raw)
		if err := AssertPublicIP(ip); err != nil {
			t.Fatalf("expected public IP %s to be allowed, got: %v", raw, err)
		}
	}
}

func signedRequest(t *testing.T, method, url, secret, nonce string, body []byte) *http.Request {
	t.Helper()
	ts := time.Now().Unix()
	sig := ComputeHMAC(secret, ts, nonce, body)
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}
	req.Header.Set("X-NC-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-NC-Nonce", nonce)
	req.Header.Set("X-NC-Signature", sig)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func TestHealthEndpointsAuthAndReplay(t *testing.T) {
	secret := "agent-secret-health-001"
	cfg := ServerConfig{
		Secret:       secret,
		AgentID:      "agent-cn-ct-1",
		AgentName:    "CN Telecom SH",
		ProbeGroup:   "cn_ct",
		SupportsIPv6: true,
		SupportsICMP: true,
	}
	ts := httptest.NewServer(NewHandler(cfg, NewProber(ProberOptions{}), NewNonceStore(DefaultNonceTTL, DefaultMaxNonceEntries)))
	defer ts.Close()

	// Unauthenticated request rejected
	resp, err := http.Get(ts.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth headers, got %d", resp.StatusCode)
	}

	// Valid HMAC on /v1/health succeeds
	req1 := signedRequest(t, http.MethodGet, ts.URL+"/v1/health", secret, "health-nonce-1", nil)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("signed GET /v1/health failed: %v", err)
	}
	defer resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /v1/health, got %d", resp1.StatusCode)
	}
	var healthBody struct {
		OK    bool `json:"ok"`
		Agent struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			ProbeGroup string `json:"probeGroup"`
		} `json:"agent"`
		Capabilities struct {
			Tcping bool `json:"tcping"`
			Icmp   bool `json:"icmp"`
			Dns    bool `json:"dns"`
			TlsSni bool `json:"tlsSni"`
			Ipv6   bool `json:"ipv6"`
		} `json:"capabilities"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp1.Body).Decode(&healthBody); err != nil {
		t.Fatalf("failed to decode health JSON: %v", err)
	}
	if !healthBody.OK || healthBody.Agent.ID != "agent-cn-ct-1" || !healthBody.Capabilities.TlsSni || !healthBody.Capabilities.Ipv6 || healthBody.Version == "" {
		t.Fatalf("unexpected health payload: %+v", healthBody)
	}

	// Replaying exact same nonce fails with 401
	reqReplay := signedRequest(t, http.MethodGet, ts.URL+"/v1/health", secret, "health-nonce-1", nil)
	respReplay, err := http.DefaultClient.Do(reqReplay)
	if err != nil {
		t.Fatalf("replay request failed: %v", err)
	}
	respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed nonce, got %d", respReplay.StatusCode)
	}

	// /health alias also works with fresh nonce
	reqAlias := signedRequest(t, http.MethodGet, ts.URL+"/health", secret, "health-nonce-2", nil)
	respAlias, err := http.DefaultClient.Do(reqAlias)
	if err != nil {
		t.Fatalf("signed GET /health alias failed: %v", err)
	}
	respAlias.Body.Close()
	if respAlias.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /health alias, got %d", respAlias.StatusCode)
	}
}

func TestProbeValidationAndSsrfEgressBlock(t *testing.T) {
	secret := "agent-secret-ssrf-002"
	cfg := ServerConfig{
		Secret:     secret,
		AgentID:    "agent-ssrf-1",
		AgentName:  "SSRF Test Agent",
		ProbeGroup: "overseas",
	}

	// Local loopback TCP listener to prove ZERO dial attempts reach private IPs
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start local listener: %v", err)
	}
	defer ln.Close()
	var dialCount atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dialCount.Add(1)
			conn.Close()
		}
	}()
	localPort := ln.Addr().(*net.TCPAddr).Port

	// Custom resolver simulating DNS rebinding / metadata resolution
	prober := NewProber(ProberOptions{
		lookupIPFn: func(_ context.Context, _ string, host string) ([]net.IP, error) {
			if host == "rebind-metadata.example.com" {
				return []net.IP{net.ParseIP("169.254.169.254")}, nil
			}
			if host == "public-dns.example.com" {
				return []net.IP{net.ParseIP("203.0.113.42")}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host}
		},
	})
	ts := httptest.NewServer(NewHandler(cfg, prober, NewNonceStore(DefaultNonceTTL, DefaultMaxNonceEntries)))
	defer ts.Close()

	// 1. >10 targets rejected with 400
	eleven := make([]map[string]any, 11)
	for i := range eleven {
		eleven[i] = map[string]any{
			"id":         "t" + strconv.Itoa(i),
			"checkType":  "tcping",
			"targetHost": "203.0.113.10",
			"targetPort": 443,
			"timeoutMs":  1000,
		}
	}
	body11, _ := json.Marshal(map[string]any{"targets": eleven})
	resp11, err := http.DefaultClient.Do(signedRequest(t, http.MethodPost, ts.URL+"/v1/probe", secret, "n-11", body11))
	if err != nil {
		t.Fatalf("POST 11 targets failed: %v", err)
	}
	resp11.Body.Close()
	if resp11.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for >10 targets, got %d", resp11.StatusCode)
	}

	// 2. Empty targets rejected with 400
	body0 := []byte(`{"targets":[]}`)
	resp0, err := http.DefaultClient.Do(signedRequest(t, http.MethodPost, ts.URL+"/v1/probe", secret, "n-0", body0))
	if err != nil {
		t.Fatalf("POST 0 targets failed: %v", err)
	}
	resp0.Body.Close()
	if resp0.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for 0 targets, got %d", resp0.StatusCode)
	}

	// 3. Oversized body (> 64 KiB) rejected with 413
	hugeBody := []byte(`{"padding":"` + strings.Repeat("a", 70*1024) + `"}`)
	respHuge, err := http.DefaultClient.Do(signedRequest(t, http.MethodPost, ts.URL+"/v1/probe", secret, "n-huge", hugeBody))
	if err != nil {
		t.Fatalf("POST huge body failed: %v", err)
	}
	respHuge.Body.Close()
	if respHuge.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >64KiB body, got %d", respHuge.StatusCode)
	}

	// 4. SSRF egress block on literal 127.0.0.1, DNS-resolved metadata IP, and DNS public success in same batch
	ssrfPayload, _ := json.Marshal(map[string]any{
		"targets": []map[string]any{
			{
				"id":         "ssrf-loopback",
				"checkType":  "tcping",
				"targetHost": "127.0.0.1",
				"targetPort": localPort,
				"timeoutMs":  1000,
			},
			{
				"id":         "ssrf-dns-meta",
				"checkType":  "tcping",
				"targetHost": "rebind-metadata.example.com",
				"targetPort": 80,
				"timeoutMs":  1000,
			},
			{
				"id":         "ssrf-dns-query",
				"checkType":  "dns",
				"targetHost": "rebind-metadata.example.com",
				"timeoutMs":  1000,
			},
			{
				"id":         "public-dns-ok",
				"checkType":  "dns",
				"targetHost": "public-dns.example.com",
				"ipVersion":  4,
				"timeoutMs":  1000,
			},
		},
	})
	respSsrf, err := http.DefaultClient.Do(signedRequest(t, http.MethodPost, ts.URL+"/v1/probe", secret, "n-ssrf", ssrfPayload))
	if err != nil {
		t.Fatalf("POST ssrf batch failed: %v", err)
	}
	defer respSsrf.Body.Close()
	if respSsrf.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 per-target response, got %d", respSsrf.StatusCode)
	}
	var probeResp ProbeResponse
	if err := json.NewDecoder(respSsrf.Body).Decode(&probeResp); err != nil {
		t.Fatalf("failed to decode probe response: %v", err)
	}
	if len(probeResp.Observations) != 4 {
		t.Fatalf("expected 4 observations, got %d", len(probeResp.Observations))
	}
	for i := 0; i < 3; i++ {
		obs := probeResp.Observations[i]
		if obs.Success || obs.ErrorClass != "probe_error" || !strings.Contains(strings.ToLower(obs.ErrorDetail), "ssrf") {
			t.Fatalf("observation[%d] (%s) should be SSRF-blocked probe_error, got: %+v", i, obs.TargetID, obs)
		}
	}
	pubObs := probeResp.Observations[3]
	if !pubObs.Success || pubObs.ResolvedIP != "203.0.113.42" || pubObs.IPVersion == nil || *pubObs.IPVersion != 4 || pubObs.ErrorClass != "none" {
		t.Fatalf("expected public DNS observation to succeed, got: %+v", pubObs)
	}
	if got := dialCount.Load(); got != 0 {
		t.Fatalf("SSRF guard leaked %d connection(s) to 127.0.0.1 listener!", got)
	}
}

func makeSelfSignedCert(t *testing.T, commonName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		DNSNames:              []string{commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestProbeTcpingAndCustomSniTlsHandshake(t *testing.T) {
	secret := "agent-secret-tls-003"

	// 1. Local TCP echo/accept server for tcping
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen failed: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	tcpPort := tcpLn.Addr().(*net.TCPAddr).Port

	// 2. Local TLS server with custom CN="www.microsoft.com" capturing received SNI
	cert := makeSelfSignedCert(t, "www.microsoft.com")
	var receivedSNI atomic.Value
	tlsCfg := &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			receivedSNI.Store(hello.ServerName)
			return &cert, nil
		},
	}
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls listen failed: %v", err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	tlsPort := tlsLn.Addr().(*net.TCPAddr).Port

	// 3. Closed loopback port for unreachable test
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("closed port probe setup failed: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	closedLn.Close()

	// Opt-in test hook allowing loopback dialing ONLY inside unit tests
	prober := NewProber(ProberOptions{allowPrivateIPs: true})
	cfg := ServerConfig{
		Secret:     secret,
		AgentID:    "agent-local-1",
		AgentName:  "Local Test Agent",
		ProbeGroup: "cn_ct",
	}
	ts := httptest.NewServer(NewHandler(cfg, prober, NewNonceStore(DefaultNonceTTL, DefaultMaxNonceEntries)))
	defer ts.Close()

	reqBody, _ := json.Marshal(map[string]any{
		"targets": []map[string]any{
			{
				"id":             "t-tcp-ok",
				"idempotencyKey": "k-tcp-ok",
				"checkType":      "tcping",
				"targetHost":     "127.0.0.1",
				"targetPort":     tcpPort,
				"ipVersion":      4,
				"timeoutMs":      2000,
			},
			{
				"id":             "t-tls-sni",
				"idempotencyKey": "k-tls-sni",
				"checkType":      "tls_sni",
				"targetHost":     "127.0.0.1",
				"targetPort":     tlsPort,
				"targetSni":      "www.microsoft.com",
				"ipVersion":      "auto",
				"timeoutMs":      99999, // verifies clamping <= 5000ms without failing
			},
			{
				"id":             "t-tcp-closed",
				"idempotencyKey": "k-tcp-closed",
				"checkType":      "tcping",
				"targetHost":     "127.0.0.1",
				"targetPort":     closedPort,
				"timeoutMs":      1000,
			},
			{
				"id":             "t-icmp",
				"idempotencyKey": "k-icmp",
				"checkType":      "icmp_ping",
				"targetHost":     "127.0.0.1",
				"timeoutMs":      500,
			},
		},
	})

	resp, err := http.DefaultClient.Do(signedRequest(t, http.MethodPost, ts.URL+"/v1/probe", secret, "n-probe-1", reqBody))
	if err != nil {
		t.Fatalf("POST /v1/probe failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(raw))
	}

	var out ProbeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if len(out.Observations) != 4 {
		t.Fatalf("expected 4 observations, got %d", len(out.Observations))
	}

	// Verify tcping success
	tcpObs := out.Observations[0]
	if !tcpObs.Success || tcpObs.ResolvedIP != "127.0.0.1" || !tcpObs.ConnectedIPKnown || tcpObs.IPVersion == nil || *tcpObs.IPVersion != 4 || tcpObs.ErrorClass != "none" || tcpObs.RttAvgMs == nil || *tcpObs.RttAvgMs < 0 {
		t.Fatalf("unexpected tcping observation: %+v", tcpObs)
	}

	// Verify custom-SNI TLS handshake extracting CN=www.microsoft.com
	tlsObs := out.Observations[1]
	if !tlsObs.Success || tlsObs.TLSCertSubject != "CN=www.microsoft.com" || tlsObs.ResolvedIP != "127.0.0.1" || !tlsObs.ConnectedIPKnown || tlsObs.ErrorClass != "none" {
		t.Fatalf("unexpected tls_sni observation: %+v", tlsObs)
	}
	if gotSNI, _ := receivedSNI.Load().(string); gotSNI != "www.microsoft.com" {
		t.Fatalf("expected TLS server to receive SNI www.microsoft.com, got %q", gotSNI)
	}

	// Verify unreachable closed port
	closedObs := out.Observations[2]
	if closedObs.Success || closedObs.ErrorClass != "target_unreachable" || closedObs.ResolvedIP != "127.0.0.1" {
		t.Fatalf("expected target_unreachable for closed port, got: %+v", closedObs)
	}

	// Verify icmp_ping handled cleanly without panic (either succeeds if privileged or probe_error if unprivileged)
	icmpObs := out.Observations[3]
	if icmpObs.ProbeCode != "agent-local-1" || icmpObs.TargetID != "t-icmp" {
		t.Fatalf("unexpected icmp observation metadata: %+v", icmpObs)
	}
	if !icmpObs.Success && icmpObs.ErrorClass != "probe_error" && icmpObs.ErrorClass != "timeout" && icmpObs.ErrorClass != "target_unreachable" {
		t.Fatalf("unexpected icmp errorClass: %+v", icmpObs)
	}
}

func TestCrossLanguageGoldenHMACAndConcurrentReplayRace(t *testing.T) {
	const (
		goldenSecret = "golden-shared-secret"
		goldenTS     = int64(1765120000)
		goldenNonce  = "golden-nonce-001"
		goldenBody   = `{"targets":[]}`
		expectedHex  = "abc2c2205b66c81afa185ecef82a843c65a0ae110653b0f61655b0f4af3b5517"
	)

	gotHex := ComputeHMAC(goldenSecret, goldenTS, goldenNonce, []byte(goldenBody))
	if gotHex != expectedHex {
		t.Fatalf("golden HMAC mismatch: got %s want %s", gotHex, expectedHex)
	}
	if err := VerifyHMACAt(goldenSecret, goldenTS, goldenNonce, []byte(goldenBody), expectedHex, time.Unix(goldenTS+30, 0)); err != nil {
		t.Fatalf("VerifyHMACAt failed for golden vector: %v", err)
	}

	// Zone-ID IPv6 literal must be rejected by hostname SSRF guard
	if err := AssertPublicHostname("fe80::1%eth0"); err == nil {
		t.Fatalf("expected IPv6 zone-ID target %q to be rejected", "fe80::1%eth0")
	}

	// 20 concurrent goroutines replaying the same signed request -> exactly 1 succeeds, 19 get 401
	secret := "race-secret-004"
	cfg := ServerConfig{
		Secret:     secret,
		AgentID:    "agent-race-1",
		AgentName:  "Race Test",
		ProbeGroup: "overseas",
	}
	ts := httptest.NewServer(NewHandler(cfg, NewProber(ProberOptions{}), NewNonceStore(DefaultNonceTTL, DefaultMaxNonceEntries)))
	defer ts.Close()

	reqTS := time.Now().Unix()
	sharedNonce := "shared-race-nonce-xyz"
	sig := ComputeHMAC(secret, reqTS, sharedNonce, nil)

	const workers = 20
	var okCount atomic.Int32
	var unauthCount atomic.Int32
	done := make(chan struct{}, workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			req, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/health", nil)
			if err != nil {
				return
			}
			req.Header.Set("X-NC-Timestamp", strconv.FormatInt(reqTS, 10))
			req.Header.Set("X-NC-Nonce", sharedNonce)
			req.Header.Set("X-NC-Signature", sig)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusUnauthorized:
				unauthCount.Add(1)
			}
		}()
	}
	for i := 0; i < workers; i++ {
		<-done
	}

	if okCount.Load() != 1 || unauthCount.Load() != workers-1 {
		t.Fatalf("expected exactly 1 ok and %d unauthorized under concurrent replay, got ok=%d unauth=%d", workers-1, okCount.Load(), unauthCount.Load())
	}
}

func TestNonceBoundaryReplayAtSkewEdge(t *testing.T) {
	minRecommendedTTL := time.Duration(2*MaxClockSkewSeconds+10) * time.Second
	if DefaultNonceTTL < minRecommendedTTL {
		t.Fatalf("expected DefaultNonceTTL (%v) >= %v", DefaultNonceTTL, minRecommendedTTL)
	}

	const (
		secret = "boundary-secret-005"
		reqTS  = int64(1_765_120_000)
		nonce  = "boundary-skew-nonce-1"
	)

	// t0 is the earliest wall-clock instant VerifyHMACAt accepts reqTS (reqTS - 60.000s).
	t0 := time.Unix(reqTS-MaxClockSkewSeconds, 0)
	var nowUnixNano atomic.Int64
	nowUnixNano.Store(t0.UnixNano())

	store := NewNonceStore(DefaultNonceTTL, DefaultMaxNonceEntries)
	store.nowFn = func() time.Time { return time.Unix(0, nowUnixNano.Load()) }

	cfg := ServerConfig{
		Secret:     secret,
		AgentID:    "agent-boundary-1",
		AgentName:  "Boundary Test",
		ProbeGroup: "overseas",
	}
	ts := httptest.NewServer(NewHandler(cfg, NewProber(ProberOptions{}), store))
	defer ts.Close()

	sig := ComputeHMAC(secret, reqTS, nonce, nil)
	sendHealth := func() *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/health", nil)
		if err != nil {
			t.Fatalf("failed to build health request: %v", err)
		}
		req.Header.Set(HeaderTimestamp, strconv.FormatInt(reqTS, 10))
		req.Header.Set(HeaderNonce, nonce)
		req.Header.Set(HeaderSignature, sig)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /v1/health failed: %v", err)
		}
		return resp
	}

	// First request at t0 (T - 60.000s) succeeds.
	resp1 := sendHealth()
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 at t0 (T-60s), got %d", resp1.StatusCode)
	}

	// Advance to t0 + 120.2s (T + 60.200s): VerifyHMACAt still accepts skew=60s,
	// so NonceStore MUST still reject the replayed nonce.
	tBoundary := t0.Add(120*time.Second + 200*time.Millisecond)
	if err := VerifyHMACAt(secret, reqTS, nonce, nil, sig, tBoundary); err != nil {
		t.Fatalf("expected VerifyHMACAt to still accept reqTS at t0+120.2s, got: %v", err)
	}
	nowUnixNano.Store(tBoundary.UnixNano())

	respReplay := sendHealth()
	respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on boundary replay at t0+120.2s, got %d", respReplay.StatusCode)
	}

	// Even with a tight 120s store TTL, AuthenticateRequest must pin expiry past T+MaxClockSkewSeconds.
	tightStore := NewNonceStore(120*time.Second, 100)
	tightNow := t0
	tightStore.nowFn = func() time.Time { return tightNow }
	tightReq, _ := http.NewRequest(http.MethodGet, "http://agent.local/v1/health", nil)
	tightReq.Header.Set(HeaderTimestamp, strconv.FormatInt(reqTS, 10))
	tightReq.Header.Set(HeaderNonce, "tight-nonce-1")
	tightReq.Header.Set(HeaderSignature, ComputeHMAC(secret, reqTS, "tight-nonce-1", nil))

	if err := AuthenticateRequest(secret, tightStore, tightReq, nil); err != nil {
		t.Fatalf("expected first request with tight store to succeed, got: %v", err)
	}
	tightNow = tBoundary
	if err := AuthenticateRequest(secret, tightStore, tightReq, nil); err == nil {
		t.Fatal("expected tight-store replay at t0+120.2s to be rejected")
	}

	// At t0 + 121s (T + 61.000s), VerifyHMACAt rejects due to clock skew > 60s.
	if err := VerifyHMACAt(secret, reqTS, nonce, nil, sig, t0.Add(121*time.Second)); err == nil {
		t.Fatal("expected VerifyHMACAt to reject reqTS at t0+121s (skew=61s)")
	}
}

func TestNonceCharsetValidationAndHealthBodyRejection(t *testing.T) {
	const secret = "smuggle-secret-006"
	now := time.Now().Unix()
	body := []byte(`{"targets":[]}`)

	invalidNonces := []string{
		"",
		".",
		"nonce.with.dot",
		`n1.{"targets":[]}`,
		"nonce with space",
		" leading",
		"trailing ",
		"nonce\nnewline",
		"nonce/slash",
		"nonce:colon",
		strings.Repeat("a", MaxNonceLength+1),
	}
	store := NewNonceStore(DefaultNonceTTL, DefaultMaxNonceEntries)
	for _, badNonce := range invalidNonces {
		sig := ComputeHMAC(secret, now, badNonce, body)
		if err := VerifyHMACAt(secret, now, badNonce, body, sig, time.Unix(now, 0)); err == nil {
			t.Fatalf("expected VerifyHMACAt to reject invalid nonce %q", badNonce)
		}
		if err := store.CheckAndRemember(badNonce); err == nil {
			t.Fatalf("expected CheckAndRemember to reject invalid nonce %q", badNonce)
		}
	}

	validNonces := []string{
		"a",
		"AbZ09_-",
		"550e8400-e29b-41d4-a716-446655440000",
		strings.Repeat("z", MaxNonceLength),
	}
	for _, goodNonce := range validNonces {
		sig := ComputeHMAC(secret, now, goodNonce, body)
		if err := VerifyHMACAt(secret, now, goodNonce, body, sig, time.Unix(now, 0)); err != nil {
			t.Fatalf("expected VerifyHMACAt to accept valid nonce %q, got: %v", goodNonce, err)
		}
		if err := store.CheckAndRemember(goodNonce); err != nil {
			t.Fatalf("expected CheckAndRemember to accept valid nonce %q, got: %v", goodNonce, err)
		}
	}

	cfg := ServerConfig{
		Secret:     secret,
		AgentID:    "agent-smuggle-1",
		AgentName:  "Smuggle Guard Test",
		ProbeGroup: "overseas",
	}
	prober := NewProber(ProberOptions{
		lookupIPFn: func(_ context.Context, _ string, host string) ([]net.IP, error) {
			if host == "public.example.com" {
				return []net.IP{net.ParseIP("203.0.113.10")}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host}
		},
	})
	ts := httptest.NewServer(NewHandler(cfg, prober, NewNonceStore(DefaultNonceTTL, DefaultMaxNonceEntries)))
	defer ts.Close()

	// 1. Validly signed GET /v1/health with non-empty body must be rejected with 400.
	reqHealthBody := signedRequest(t, http.MethodGet, ts.URL+"/v1/health", secret, "health-body-nonce", []byte(`{"unexpected":true}`))
	respHealthBody, err := http.DefaultClient.Do(reqHealthBody)
	if err != nil {
		t.Fatalf("GET /v1/health with body failed: %v", err)
	}
	respHealthBody.Body.Close()
	if respHealthBody.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for GET /v1/health with non-empty body, got %d", respHealthBody.StatusCode)
	}

	// Also verify /health alias rejects non-empty body with 400.
	reqAliasBody := signedRequest(t, http.MethodGet, ts.URL+"/health", secret, "health-alias-body-nonce", []byte("x"))
	respAliasBody, err := http.DefaultClient.Do(reqAliasBody)
	if err != nil {
		t.Fatalf("GET /health with body failed: %v", err)
	}
	respAliasBody.Body.Close()
	if respAliasBody.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for GET /health with non-empty body, got %d", respAliasBody.StatusCode)
	}

	// 2. Signed GET /v1/health with empty body but dot-containing nonce must be rejected with 401.
	reqDotNonce := signedRequest(t, http.MethodGet, ts.URL+"/v1/health", secret, "dot.nonce", nil)
	respDotNonce, err := http.DefaultClient.Do(reqDotNonce)
	if err != nil {
		t.Fatalf("GET /v1/health with dot nonce failed: %v", err)
	}
	respDotNonce.Body.Close()
	if respDotNonce.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for dot-containing nonce on /v1/health, got %d", respDotNonce.StatusCode)
	}

	// 3. End-to-end HMAC boundary smuggling attack:
	//    Capture a legitimate signed POST /v1/probe whose compact JSON contains '.', then
	//    re-split "${ts}.${nonce}.${body}" at that '.' into a new X-NC-Nonce + GET body
	//    with the identical X-NC-Signature. Both /v1/health and /v1/probe must reject it.
	origBody := []byte(`{"targets":[{"id":"t1","checkType":"dns","targetHost":"public.example.com","timeoutMs":500}]}`)
	origNonce := "probe-smuggle-orig-1"
	origTS := time.Now().Unix()
	origSig := ComputeHMAC(secret, origTS, origNonce, origBody)

	reqOrig, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/probe", bytes.NewReader(origBody))
	if err != nil {
		t.Fatalf("failed to create orig probe request: %v", err)
	}
	reqOrig.Header.Set(HeaderTimestamp, strconv.FormatInt(origTS, 10))
	reqOrig.Header.Set(HeaderNonce, origNonce)
	reqOrig.Header.Set(HeaderSignature, origSig)
	respOrig, err := http.DefaultClient.Do(reqOrig)
	if err != nil {
		t.Fatalf("orig POST /v1/probe failed: %v", err)
	}
	respOrig.Body.Close()
	if respOrig.StatusCode != http.StatusOK {
		t.Fatalf("expected orig POST /v1/probe to succeed with 200, got %d", respOrig.StatusCode)
	}

	dotIdx := bytes.IndexByte(origBody, '.')
	if dotIdx < 0 {
		t.Fatal("test bug: origBody must contain a dot")
	}
	smuggledNonce := origNonce + "." + string(origBody[:dotIdx])
	smuggledBody := origBody[dotIdx+1:]
	if ComputeHMAC(secret, origTS, smuggledNonce, smuggledBody) != origSig {
		t.Fatal("test bug: smuggled split must produce identical HMAC")
	}

	reqSmuggleHealth, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/health", bytes.NewReader(smuggledBody))
	if err != nil {
		t.Fatalf("failed to create smuggled health request: %v", err)
	}
	reqSmuggleHealth.Header.Set(HeaderTimestamp, strconv.FormatInt(origTS, 10))
	reqSmuggleHealth.Header.Set(HeaderNonce, smuggledNonce)
	reqSmuggleHealth.Header.Set(HeaderSignature, origSig)
	respSmuggleHealth, err := http.DefaultClient.Do(reqSmuggleHealth)
	if err != nil {
		t.Fatalf("smuggled GET /v1/health failed: %v", err)
	}
	respSmuggleHealth.Body.Close()
	if respSmuggleHealth.StatusCode != http.StatusBadRequest && respSmuggleHealth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected smuggled GET /v1/health to be rejected with 400 or 401, got %d", respSmuggleHealth.StatusCode)
	}

	reqSmuggleProbe, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/probe", bytes.NewReader(smuggledBody))
	if err != nil {
		t.Fatalf("failed to create smuggled probe request: %v", err)
	}
	reqSmuggleProbe.Header.Set(HeaderTimestamp, strconv.FormatInt(origTS, 10))
	reqSmuggleProbe.Header.Set(HeaderNonce, smuggledNonce)
	reqSmuggleProbe.Header.Set(HeaderSignature, origSig)
	respSmuggleProbe, err := http.DefaultClient.Do(reqSmuggleProbe)
	if err != nil {
		t.Fatalf("smuggled POST /v1/probe failed: %v", err)
	}
	respSmuggleProbe.Body.Close()
	if respSmuggleProbe.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected smuggled POST /v1/probe with dot nonce to be rejected with 401, got %d", respSmuggleProbe.StatusCode)
	}
}

func TestFinalFixWaveI9bHardening(t *testing.T) {
	// 1. SupportsICMP defaults to false and respects PROBE_SUPPORTS_ICMP env override
	t.Setenv("PROBE_SUPPORTS_ICMP", "")
	if cfg := loadConfigFromEnv(); cfg.SupportsICMP {
		t.Fatalf("expected SupportsICMP to default to false, got true")
	}
	t.Setenv("PROBE_SUPPORTS_ICMP", "true")
	if cfg := loadConfigFromEnv(); !cfg.SupportsICMP {
		t.Fatalf("expected SupportsICMP=true when PROBE_SUPPORTS_ICMP=true")
	}

	// 2. Single-label hostnames (Docker/K8s internal services) are rejected by AssertPublicHostname
	for _, internalHost := range []string{"metadata", "redis", "db", "kubernetes", "metadata."} {
		if err := AssertPublicHostname(internalHost); err == nil {
			t.Fatalf("expected single-label hostname %q to be rejected", internalHost)
		}
	}
	if err := AssertPublicHostname("edge.example.com"); err != nil {
		t.Fatalf("expected valid FQDN to pass AssertPublicHostname, got %v", err)
	}

	// 3. AssertPublicIP runs BEFORE reqVer check so private IP with mismatched ipVersion still triggers SSRF block
	prober := NewProber(ProberOptions{})
	meta := AgentMeta{ID: "a1", Name: "Agent 1", ProbeGroup: "overseas"}
	ssrfObs := prober.probeOne(context.Background(), meta, ProbeTarget{
		ID:         "t-ssrf-order",
		CheckType:  "tcping",
		TargetHost: "127.0.0.1",
		TargetPort: 443,
		IPVersion:  6,
		TimeoutMs:  1000,
	})
	if ssrfObs.Success || ssrfObs.ConnectedIPKnown || ssrfObs.ErrorClass != "probe_error" || !strings.Contains(strings.ToLower(ssrfObs.ErrorDetail), "ssrf") {
		t.Fatalf("expected SSRF probe_error before reqVer mismatch for 127.0.0.1/v6, got %+v", ssrfObs)
	}

	// 4. ConnectedIPKnown is false on early validation errors and TCP dial failures
	emptyObs := prober.probeOne(context.Background(), meta, ProbeTarget{
		ID:         "t-empty",
		CheckType:  "tcping",
		TargetHost: "",
		TargetPort: 443,
	})
	if emptyObs.ConnectedIPKnown || emptyObs.Success || emptyObs.ErrorClass != "probe_error" {
		t.Fatalf("expected ConnectedIPKnown=false on empty targetHost, got %+v", emptyObs)
	}

	badTypeObs := prober.probeOne(context.Background(), meta, ProbeTarget{
		ID:         "t-bad-type",
		CheckType:  "bogus",
		TargetHost: "1.1.1.1",
	})
	if badTypeObs.ConnectedIPKnown || badTypeObs.Success || badTypeObs.ErrorClass != "probe_error" {
		t.Fatalf("expected ConnectedIPKnown=false on unsupported checkType, got %+v", badTypeObs)
	}

	// Closed local port dial error -> ConnectedIPKnown must be false
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate ephemeral port: %v", err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	localProber := NewProber(ProberOptions{allowPrivateIPs: true})
	dialErrObs := localProber.probeOne(context.Background(), meta, ProbeTarget{
		ID:         "t-dial-fail",
		CheckType:  "tcping",
		TargetHost: "127.0.0.1",
		TargetPort: closedPort,
		IPVersion:  4,
		TimeoutMs:  1000,
	})
	if dialErrObs.Success || dialErrObs.ConnectedIPKnown {
		t.Fatalf("expected ConnectedIPKnown=false on TCP dial failure, got %+v", dialErrObs)
	}

	// 5. ICMP Echo Reply verification requires payload[1] == 0
	validReply := []byte{0, 0, 0, 0, 0x12, 0x34, 0x00, 0x01}
	if !isMatchingICMPEchoReply(validReply, 4, 0, 0x1234, 1) {
		t.Fatalf("expected valid ICMPv4 Echo Reply (type=0, code=0) to match")
	}
	nonZeroCodeReply := []byte{0, 3, 0, 0, 0x12, 0x34, 0x00, 0x01}
	if isMatchingICMPEchoReply(nonZeroCodeReply, 4, 0, 0x1234, 1) {
		t.Fatalf("expected ICMP Echo Reply with non-zero code=3 to be rejected")
	}
	validV6Reply := []byte{129, 0, 0, 0, 0xab, 0xcd, 0x00, 0x02}
	if !isMatchingICMPEchoReply(validV6Reply, 6, 129, 0xabcd, 2) {
		t.Fatalf("expected valid ICMPv6 Echo Reply (type=129, code=0) to match")
	}
	nonZeroV6Reply := []byte{129, 1, 0, 0, 0xab, 0xcd, 0x00, 0x02}
	if isMatchingICMPEchoReply(nonZeroV6Reply, 6, 129, 0xabcd, 2) {
		t.Fatalf("expected ICMPv6 Echo Reply with non-zero code=1 to be rejected")
	}
}

