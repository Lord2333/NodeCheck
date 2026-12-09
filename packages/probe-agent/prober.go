package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	MaxTargetsPerRequest   = 10
	MaxTargetTimeoutMs     = 5000
	MinTargetTimeoutMs     = 100
	DefaultTargetTimeoutMs = 5000
	MaxErrorDetailLen      = 500
)

// IPVersion represents 0 ("auto"), 4, or 6 and unmarshals cleanly from JSON numbers or strings.
type IPVersion int

func (v *IPVersion) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" || raw == `""` || raw == `"auto"` {
		*v = 0
		return nil
	}
	if raw == "4" || raw == `"4"` {
		*v = 4
		return nil
	}
	if raw == "6" || raw == `"6"` {
		*v = 6
		return nil
	}
	return fmt.Errorf("invalid ipVersion %s: expected 4, 6, or \"auto\"", raw)
}

type ProbeTarget struct {
	ID             string    `json:"id,omitempty"`
	IdempotencyKey string    `json:"idempotencyKey,omitempty"`
	CheckType      string    `json:"checkType"`
	TargetHost     string    `json:"targetHost"`
	TargetPort     int       `json:"targetPort,omitempty"`
	TargetSni      string    `json:"targetSni,omitempty"`
	IPVersion      IPVersion `json:"ipVersion,omitempty"`
	TimeoutMs      int       `json:"timeoutMs,omitempty"`
}

type ProbeRequest struct {
	Targets []ProbeTarget `json:"targets"`
}

type ProbeObservation struct {
	TargetID         string   `json:"targetId,omitempty"`
	IdempotencyKey   string   `json:"idempotencyKey,omitempty"`
	ProbeCode        string   `json:"probeCode"`
	ProbeGroup       string   `json:"probeGroup"`
	ProbeLabel       string   `json:"probeLabel,omitempty"`
	CheckType        string   `json:"checkType"`
	IPVersion        *int     `json:"ipVersion,omitempty"`
	ResolvedIP       string   `json:"resolvedIp,omitempty"`
	ConnectedIPKnown bool     `json:"connectedIpKnown"`
	Success          bool     `json:"success"`
	LossPct          *float64 `json:"lossPct,omitempty"`
	RttMinMs         *float64 `json:"rttMinMs,omitempty"`
	RttAvgMs         *float64 `json:"rttAvgMs,omitempty"`
	RttMaxMs         *float64 `json:"rttMaxMs,omitempty"`
	TLSCertSubject   string   `json:"tlsCertSubject,omitempty"`
	ErrorClass       string   `json:"errorClass"`
	ErrorDetail      string   `json:"errorDetail,omitempty"`
	ObservedAt       int64    `json:"observedAt"`
}

type ProbeResponse struct {
	OK           bool               `json:"ok"`
	AgentID      string             `json:"agentId"`
	Observations []ProbeObservation `json:"observations"`
}

type AgentMeta struct {
	ID         string
	Name       string
	ProbeGroup string
}

// ProberOptions configures a Prober. Test-only overrides remain unexported so production
// entrypoints and HTTP callers can never weaken SSRF egress protection.
type ProberOptions struct {
	allowPrivateIPs bool
	lookupIPFn      func(ctx context.Context, network, host string) ([]net.IP, error)
}

type Prober struct {
	allowPrivateIPs bool
	lookupIPFn      func(ctx context.Context, network, host string) ([]net.IP, error)
	icmpSeq         atomic.Uint32
}

func NewProber(opts ProberOptions) *Prober {
	lookup := opts.lookupIPFn
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIP
	}
	return &Prober{
		allowPrivateIPs: opts.allowPrivateIPs,
		lookupIPFn:      lookup,
	}
}

func clampTimeoutMs(timeoutMs int) time.Duration {
	if timeoutMs <= 0 {
		timeoutMs = DefaultTargetTimeoutMs
	}
	if timeoutMs < MinTargetTimeoutMs {
		timeoutMs = MinTargetTimeoutMs
	}
	if timeoutMs > MaxTargetTimeoutMs {
		timeoutMs = MaxTargetTimeoutMs
	}
	return time.Duration(timeoutMs) * time.Millisecond
}

func float64Ptr(v float64) *float64 {
	rounded := math.Round(v*100) / 100
	return &rounded
}

func intPtr(v int) *int {
	return &v
}

func truncateErrorDetail(msg string) string {
	trimmed := strings.TrimSpace(msg)
	if len(trimmed) > MaxErrorDetailLen {
		return trimmed[:MaxErrorDetailLen-3] + "..."
	}
	return trimmed
}

func isTimeoutError(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return false
}

func cleanTargetHost(raw string) string {
	host := strings.TrimSpace(raw)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return host
}

func normalizeIP(ip net.IP) (net.IP, int, error) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return nil, 0, errors.New("invalid IP address")
	}
	unmapped := addr.Unmap()
	if unmapped.Is4() {
		b4 := unmapped.As4()
		return net.IP(b4[:]), 4, nil
	}
	b16 := unmapped.As16()
	return net.IP(b16[:]), 6, nil
}

// ProbeBatch executes up to MaxTargetsPerRequest targets concurrently while preserving order.
func (p *Prober) ProbeBatch(ctx context.Context, meta AgentMeta, targets []ProbeTarget) []ProbeObservation {
	results := make([]ProbeObservation, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, tgt ProbeTarget) {
			defer wg.Done()
			results[idx] = p.probeOne(ctx, meta, tgt)
		}(i, target)
	}
	wg.Wait()
	return results
}

func (p *Prober) probeOne(parentCtx context.Context, meta AgentMeta, target ProbeTarget) ProbeObservation {
	timeout := clampTimeoutMs(target.TimeoutMs)
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	base := ProbeObservation{
		TargetID:         target.ID,
		IdempotencyKey:   target.IdempotencyKey,
		ProbeCode:        meta.ID,
		ProbeGroup:       meta.ProbeGroup,
		ProbeLabel:       meta.Name,
		CheckType:        target.CheckType,
		ConnectedIPKnown: false,
		ObservedAt:       time.Now().UnixMilli(),
	}

	host := cleanTargetHost(target.TargetHost)
	if host == "" {
		base.Success = false
		base.ErrorClass = "probe_error"
		base.ErrorDetail = "targetHost is required"
		return base
	}

	switch target.CheckType {
	case "tcping":
		return p.probeTCPing(ctx, base, host, target.TargetPort, target.IPVersion, timeout)
	case "tls_sni":
		port := target.TargetPort
		if port == 0 {
			port = 443
		}
		return p.probeTLSSNI(ctx, base, host, port, target.TargetSni, target.IPVersion, timeout)
	case "dns":
		return p.probeDNS(ctx, base, host, target.IPVersion)
	case "icmp_ping":
		return p.probeICMP(ctx, base, host, target.IPVersion, timeout)
	default:
		base.Success = false
		base.ErrorClass = "probe_error"
		base.ErrorDetail = fmt.Sprintf("unsupported checkType: %q", target.CheckType)
		return base
	}
}

func (p *Prober) resolveAndValidateIP(
	ctx context.Context,
	host string,
	reqVer IPVersion,
) (net.IP, int, float64, error) {
	if parsed := net.ParseIP(host); parsed != nil {
		normIP, ver, err := normalizeIP(parsed)
		if err != nil {
			return nil, 0, 0, err
		}
		if !p.allowPrivateIPs {
			if err := AssertPublicIP(normIP); err != nil {
				return nil, 0, 0, err
			}
		}
		if reqVer == 4 && ver != 4 {
			return nil, 0, 0, errors.New("target IP is IPv6 but ipVersion=4 was requested")
		}
		if reqVer == 6 && ver != 6 {
			return nil, 0, 0, errors.New("target IP is IPv4 but ipVersion=6 was requested")
		}
		return normIP, ver, 0, nil
	}

	if !p.allowPrivateIPs {
		if err := AssertPublicHostname(host); err != nil {
			return nil, 0, 0, err
		}
	}

	network := "ip"
	if reqVer == 4 {
		network = "ip4"
	} else if reqVer == 6 {
		network = "ip6"
	}

	start := time.Now()
	ips, err := p.lookupIPFn(ctx, network, host)
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return nil, 0, elapsedMs, err
	}
	if len(ips) == 0 {
		return nil, 0, elapsedMs, fmt.Errorf("no DNS records found for %s", host)
	}

	var chosenIP net.IP
	var chosenVer int
	for _, rawIP := range ips {
		normIP, ver, normErr := normalizeIP(rawIP)
		if normErr != nil {
			continue
		}
		if !p.allowPrivateIPs {
			if ssrfErr := AssertPublicIP(normIP); ssrfErr != nil {
				return nil, 0, elapsedMs, ssrfErr
			}
		}
		if reqVer == 4 && ver != 4 {
			continue
		}
		if reqVer == 6 && ver != 6 {
			continue
		}
		if chosenIP == nil || (reqVer == 0 && chosenVer == 6 && ver == 4) {
			chosenIP = normIP
			chosenVer = ver
		}
	}

	if chosenIP == nil {
		return nil, 0, elapsedMs, fmt.Errorf("no matching IP records for %s", host)
	}
	return chosenIP, chosenVer, elapsedMs, nil
}

func applyResolveFailure(obs ProbeObservation, ctx context.Context, err error) ProbeObservation {
	obs.Success = false
	obs.ConnectedIPKnown = false
	obs.LossPct = float64Ptr(100)
	if errors.Is(err, errSSRFBlocked) {
		obs.ErrorClass = "probe_error"
		obs.ErrorDetail = truncateErrorDetail(err.Error())
		return obs
	}
	if isTimeoutError(ctx, err) {
		obs.ErrorClass = "timeout"
		obs.ErrorDetail = truncateErrorDetail(err.Error())
		return obs
	}
	obs.ErrorClass = "target_unreachable"
	obs.ErrorDetail = truncateErrorDetail(err.Error())
	return obs
}

func (p *Prober) probeTCPing(
	ctx context.Context,
	obs ProbeObservation,
	host string,
	port int,
	ipVer IPVersion,
	timeout time.Duration,
) ProbeObservation {
	if port < 1 || port > 65535 {
		obs.Success = false
		obs.ConnectedIPKnown = false
		obs.ErrorClass = "probe_error"
		obs.ErrorDetail = "tcping requires targetPort between 1 and 65535"
		return obs
	}

	ip, ver, _, err := p.resolveAndValidateIP(ctx, host, ipVer)
	if err != nil {
		return applyResolveFailure(obs, ctx, err)
	}

	obs.ResolvedIP = ip.String()
	obs.IPVersion = intPtr(ver)

	network := "tcp4"
	if ver == 6 {
		network = "tcp6"
	}
	dialer := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))

	start := time.Now()
	conn, err := dialer.DialContext(ctx, network, addr)
	rttMs := float64(time.Since(start).Microseconds()) / 1000.0
	obs.ObservedAt = time.Now().UnixMilli()

	if err != nil {
		obs.Success = false
		obs.ConnectedIPKnown = false
		obs.LossPct = float64Ptr(100)
		if isTimeoutError(ctx, err) {
			obs.ErrorClass = "timeout"
		} else {
			obs.ErrorClass = "target_unreachable"
		}
		obs.ErrorDetail = truncateErrorDetail(err.Error())
		return obs
	}
	_ = conn.Close()

	obs.ConnectedIPKnown = true
	obs.Success = true
	obs.LossPct = float64Ptr(0)
	obs.RttMinMs = float64Ptr(rttMs)
	obs.RttAvgMs = float64Ptr(rttMs)
	obs.RttMaxMs = float64Ptr(rttMs)
	obs.ErrorClass = "none"
	return obs
}

func (p *Prober) probeTLSSNI(
	ctx context.Context,
	obs ProbeObservation,
	host string,
	port int,
	targetSni string,
	ipVer IPVersion,
	timeout time.Duration,
) ProbeObservation {
	if port < 1 || port > 65535 {
		obs.Success = false
		obs.ConnectedIPKnown = false
		obs.ErrorClass = "probe_error"
		obs.ErrorDetail = "tls_sni requires targetPort between 1 and 65535"
		return obs
	}

	ip, ver, _, err := p.resolveAndValidateIP(ctx, host, ipVer)
	if err != nil {
		return applyResolveFailure(obs, ctx, err)
	}

	obs.ResolvedIP = ip.String()
	obs.IPVersion = intPtr(ver)

	network := "tcp4"
	if ver == 6 {
		network = "tcp6"
	}
	dialer := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))

	start := time.Now()
	rawConn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		obs.ObservedAt = time.Now().UnixMilli()
		obs.Success = false
		obs.ConnectedIPKnown = false
		obs.LossPct = float64Ptr(100)
		if isTimeoutError(ctx, err) {
			obs.ErrorClass = "timeout"
		} else {
			obs.ErrorClass = "target_unreachable"
		}
		obs.ErrorDetail = truncateErrorDetail(err.Error())
		return obs
	}
	defer rawConn.Close()
	obs.ConnectedIPKnown = true

	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(timeout))
	}

	serverName := strings.TrimSpace(targetSni)
	if serverName == "" && net.ParseIP(host) == nil {
		serverName = host
	}

	// InsecureSkipVerify is intentional for REALITY / custom-SNI-to-IP verification.
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	})
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		obs.ObservedAt = time.Now().UnixMilli()
		obs.Success = false
		obs.LossPct = float64Ptr(100)
		if isTimeoutError(ctx, err) {
			obs.ErrorClass = "timeout"
		} else {
			obs.ErrorClass = "target_unreachable"
		}
		obs.ErrorDetail = truncateErrorDetail(err.Error())
		return obs
	}

	rttMs := float64(time.Since(start).Microseconds()) / 1000.0
	obs.ObservedAt = time.Now().UnixMilli()

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		subject := strings.TrimSpace(leaf.Subject.String())
		if subject == "" && len(leaf.DNSNames) > 0 {
			subject = "SAN=" + leaf.DNSNames[0]
		}
		obs.TLSCertSubject = subject
	}

	obs.Success = true
	obs.LossPct = float64Ptr(0)
	obs.RttMinMs = float64Ptr(rttMs)
	obs.RttAvgMs = float64Ptr(rttMs)
	obs.RttMaxMs = float64Ptr(rttMs)
	obs.ErrorClass = "none"
	return obs
}

func (p *Prober) probeDNS(
	ctx context.Context,
	obs ProbeObservation,
	host string,
	ipVer IPVersion,
) ProbeObservation {
	ip, ver, elapsedMs, err := p.resolveAndValidateIP(ctx, host, ipVer)
	obs.ObservedAt = time.Now().UnixMilli()
	if err != nil {
		return applyResolveFailure(obs, ctx, err)
	}

	obs.ResolvedIP = ip.String()
	obs.IPVersion = intPtr(ver)
	obs.ConnectedIPKnown = true
	obs.Success = true
	obs.LossPct = float64Ptr(0)
	obs.RttMinMs = float64Ptr(elapsedMs)
	obs.RttAvgMs = float64Ptr(elapsedMs)
	obs.RttMaxMs = float64Ptr(elapsedMs)
	obs.ErrorClass = "none"
	return obs
}

func icmpChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func isPermissionError(err error) bool {
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "permission denied")
}

func isMatchingICMPEchoReply(payload []byte, ver int, replyType byte, echoID, seq uint16) bool {
	// Handle platforms that include IPv4 header on raw ip4:icmp reads.
	if ver == 4 && len(payload) >= 20 && (payload[0]>>4) == 4 {
		ihl := int(payload[0]&0x0f) * 4
		if ihl >= 20 && ihl < len(payload) {
			payload = payload[ihl:]
		}
	}
	if len(payload) < 8 {
		return false
	}
	return payload[0] == replyType &&
		payload[1] == 0 &&
		binary.BigEndian.Uint16(payload[4:6]) == echoID &&
		binary.BigEndian.Uint16(payload[6:8]) == seq
}

func (p *Prober) probeICMP(
	ctx context.Context,
	obs ProbeObservation,
	host string,
	ipVer IPVersion,
	timeout time.Duration,
) ProbeObservation {
	ip, ver, _, err := p.resolveAndValidateIP(ctx, host, ipVer)
	if err != nil {
		return applyResolveFailure(obs, ctx, err)
	}

	obs.ResolvedIP = ip.String()
	obs.IPVersion = intPtr(ver)

	listenNet := "ip4:icmp"
	listenAddr := "0.0.0.0"
	reqType := byte(8)
	replyType := byte(0)
	if ver == 6 {
		listenNet = "ip6:ipv6-icmp"
		listenAddr = "::"
		reqType = 128
		replyType = 129
	}

	conn, err := net.ListenPacket(listenNet, listenAddr)
	if err != nil {
		obs.ObservedAt = time.Now().UnixMilli()
		obs.Success = false
		obs.ConnectedIPKnown = false
		obs.LossPct = float64Ptr(100)
		if isPermissionError(err) {
			obs.ErrorClass = "probe_error"
			obs.ErrorDetail = "icmp unavailable: insufficient privileges (CAP_NET_RAW required)"
		} else {
			obs.ErrorClass = "probe_error"
			obs.ErrorDetail = truncateErrorDetail("icmp socket error: " + err.Error())
		}
		return obs
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(timeout)
	}
	_ = conn.SetDeadline(deadline)
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	echoID := uint16((os.Getpid() ^ int(p.icmpSeq.Add(1))) & 0xffff)
	if echoID == 0 {
		echoID = 1
	}
	seq := uint16(1)

	pkt := make([]byte, 16)
	pkt[0] = reqType
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], echoID)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], "NODECHK!")
	if ver == 4 {
		csum := icmpChecksum(pkt)
		binary.BigEndian.PutUint16(pkt[2:4], csum)
	}

	start := time.Now()
	if _, err := conn.WriteTo(pkt, &net.IPAddr{IP: ip}); err != nil {
		obs.ObservedAt = time.Now().UnixMilli()
		obs.Success = false
		obs.ConnectedIPKnown = false
		obs.LossPct = float64Ptr(100)
		if isTimeoutError(ctx, err) {
			obs.ErrorClass = "timeout"
		} else {
			obs.ErrorClass = "target_unreachable"
		}
		obs.ErrorDetail = truncateErrorDetail(err.Error())
		return obs
	}

	buf := make([]byte, 1500)
	for {
		n, peer, readErr := conn.ReadFrom(buf)
		if readErr != nil {
			obs.ObservedAt = time.Now().UnixMilli()
			obs.Success = false
			obs.ConnectedIPKnown = false
			obs.LossPct = float64Ptr(100)
			if isTimeoutError(ctx, readErr) {
				obs.ErrorClass = "timeout"
			} else {
				obs.ErrorClass = "target_unreachable"
			}
			obs.ErrorDetail = truncateErrorDetail(readErr.Error())
			return obs
		}

		peerAddr, ok := peer.(*net.IPAddr)
		if !ok || !peerAddr.IP.Equal(ip) {
			continue
		}

		if isMatchingICMPEchoReply(buf[:n], ver, replyType, echoID, seq) {
			rttMs := float64(time.Since(start).Microseconds()) / 1000.0
			obs.ObservedAt = time.Now().UnixMilli()
			obs.ConnectedIPKnown = true
			obs.Success = true
			obs.LossPct = float64Ptr(0)
			obs.RttMinMs = float64Ptr(rttMs)
			obs.RttAvgMs = float64Ptr(rttMs)
			obs.RttMaxMs = float64Ptr(rttMs)
			obs.ErrorClass = "none"
			return obs
		}
	}
}

// Keep json import explicitly anchored for IPVersion.UnmarshalJSON interface check.
var _ json.Unmarshaler = (*IPVersion)(nil)
