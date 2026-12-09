package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxClockSkewSeconds    int64 = 60
	DefaultNonceTTL              = 180 * time.Second
	DefaultMaxNonceEntries       = 10000
	MaxNonceLength               = 256

	HeaderTimestamp = "X-NC-Timestamp"
	HeaderNonce     = "X-NC-Nonce"
	HeaderSignature = "X-NC-Signature"
)

var (
	ErrMissingAuthHeader = errors.New("missing authentication headers")
	ErrInvalidTimestamp  = errors.New("invalid or expired timestamp")
	ErrInvalidNonce      = errors.New("invalid nonce")
	ErrInvalidSignature  = errors.New("invalid HMAC signature")
	ErrReplayedNonce     = errors.New("replayed nonce")
)

// isValidNonce enforces ^[A-Za-z0-9_-]{1,256}$, notably rejecting '.' so callers
// cannot smuggle bytes across the "${timestamp}.${nonce}.${body}" HMAC boundary.
func isValidNonce(nonce string) bool {
	if len(nonce) == 0 || len(nonce) > MaxNonceLength {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ComputeHMAC computes lowercase hex HMAC-SHA256(secret, "${timestamp}.${nonce}.${body}").
func ComputeHMAC(secret string, timestamp int64, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write([]byte(nonce))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMAC verifies X-NC-Signature with constant-time comparison and enforces a ±60s clock skew window.
func VerifyHMAC(secret string, timestamp int64, nonce string, body []byte, signatureHex string) error {
	return VerifyHMACAt(secret, timestamp, nonce, body, signatureHex, time.Now())
}

// VerifyHMACAt performs HMAC verification against a caller-supplied reference clock.
func VerifyHMACAt(secret string, timestamp int64, nonce string, body []byte, signatureHex string, now time.Time) error {
	if secret == "" {
		return errors.New("empty signing secret")
	}
	if !isValidNonce(nonce) {
		return ErrInvalidNonce
	}
	if timestamp <= 0 {
		return ErrInvalidTimestamp
	}

	skew := now.Unix() - timestamp
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxClockSkewSeconds {
		return fmt.Errorf("%w: clock skew %ds exceeds ±%ds", ErrInvalidTimestamp, skew, MaxClockSkewSeconds)
	}

	gotBytes, err := hex.DecodeString(strings.TrimSpace(signatureHex))
	if err != nil || len(gotBytes) != sha256.Size {
		return ErrInvalidSignature
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write([]byte(nonce))
	mac.Write([]byte("."))
	mac.Write(body)
	expectedBytes := mac.Sum(nil)

	if !hmac.Equal(gotBytes, expectedBytes) {
		return ErrInvalidSignature
	}
	return nil
}

// NonceStore is a thread-safe bounded replay-protection cache with TTL expiration.
type NonceStore struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	entries    map[string]time.Time
	nowFn      func() time.Time
}

// NewNonceStore creates a bounded NonceStore with sensible defaults.
func NewNonceStore(ttl time.Duration, maxEntries int) *NonceStore {
	if ttl <= 0 {
		ttl = DefaultNonceTTL
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxNonceEntries
	}
	return &NonceStore{
		ttl:        ttl,
		maxEntries: maxEntries,
		entries:    make(map[string]time.Time),
		nowFn:      time.Now,
	}
}

func (s *NonceStore) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// CheckAndRemember rejects a nonce if it was already seen within TTL; otherwise records it.
func (s *NonceStore) CheckAndRemember(nonce string) error {
	return s.checkAndRememberAt(nonce, s.now(), time.Time{})
}

func (s *NonceStore) checkAndRememberAt(nonce string, now time.Time, minExpiry time.Time) error {
	if !isValidNonce(nonce) {
		return ErrInvalidNonce
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if exp, exists := s.entries[nonce]; exists && now.Before(exp) {
		return ErrReplayedNonce
	}

	if len(s.entries) >= s.maxEntries {
		for k, exp := range s.entries {
			if !now.Before(exp) {
				delete(s.entries, k)
			}
		}
		for len(s.entries) >= s.maxEntries {
			var oldestKey string
			var oldestExp time.Time
			first := true
			for k, exp := range s.entries {
				if first || exp.Before(oldestExp) {
					oldestKey = k
					oldestExp = exp
					first = false
				}
			}
			if first {
				break
			}
			delete(s.entries, oldestKey)
		}
	}

	exp := now.Add(s.ttl)
	if !minExpiry.IsZero() && minExpiry.After(exp) {
		exp = minExpiry
	}
	s.entries[nonce] = exp
	return nil
}

// AuthenticateRequest verifies HMAC headers first (preventing unauthenticated nonce-cache pollution)
// and then enforces single-use nonce replay rejection using the store's clock when available.
func AuthenticateRequest(secret string, store *NonceStore, r *http.Request, body []byte) error {
	now := time.Now()
	if store != nil {
		now = store.now()
	}
	return AuthenticateRequestAt(secret, store, r, body, now)
}

// AuthenticateRequestAt verifies HMAC headers and records the nonce against a specific reference clock,
// pinning nonce expiry past the request timestamp's full ±MaxClockSkewSeconds validity window.
func AuthenticateRequestAt(secret string, store *NonceStore, r *http.Request, body []byte, now time.Time) error {
	tsRaw := strings.TrimSpace(r.Header.Get(HeaderTimestamp))
	nonce := r.Header.Get(HeaderNonce)
	sig := strings.TrimSpace(r.Header.Get(HeaderSignature))
	if tsRaw == "" || nonce == "" || sig == "" {
		return ErrMissingAuthHeader
	}

	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return ErrInvalidTimestamp
	}

	if err := VerifyHMACAt(secret, ts, nonce, body, sig, now); err != nil {
		return err
	}

	if store != nil {
		minExpiry := time.Unix(ts+MaxClockSkewSeconds+2, 0)
		if err := store.checkAndRememberAt(nonce, now, minExpiry); err != nil {
			return err
		}
	}
	return nil
}
