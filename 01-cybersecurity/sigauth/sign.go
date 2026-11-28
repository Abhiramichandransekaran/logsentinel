// Package sigauth implements LogSentinel's request authentication layer:
// HMAC-SHA256 request signing, timestamp-skew enforcement, nonce-based replay
// defence and scope (RBAC) checks.
//
// Wire format (all headers required on signed requests):
//
//	X-LS-Key-Id:     agent-ingest
//	X-LS-Timestamp:  1764322560            (unix seconds)
//	X-LS-Nonce:      3f9a...               (random, single use)
//	Idempotency-Key: batch-2026-11-28-0001 (optional, but signed when present)
//	X-LS-Signature:  hex(HMAC-SHA256(secret, StringToSign))
//
// StringToSign binds every security-relevant part of the request, so changing
// the method, path, query, timestamp, nonce, idempotency key or a single body
// byte invalidates the signature.
package sigauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	Algorithm         = "LS1-HMAC-SHA256"
	HeaderKeyID       = "X-LS-Key-Id"
	HeaderTimestamp   = "X-LS-Timestamp"
	HeaderNonce       = "X-LS-Nonce"
	HeaderSignature   = "X-LS-Signature"
	HeaderIdempotency = "Idempotency-Key"
)

// StringToSign builds the canonical string covered by the signature.
// requestURI is the escaped path plus raw query (http.Request.URL.RequestURI()).
func StringToSign(method, requestURI, timestamp, nonce, idempotencyKey string, body []byte) string {
	sum := sha256.Sum256(body)
	return strings.Join([]string{
		Algorithm,
		strings.ToUpper(method),
		requestURI,
		timestamp,
		nonce,
		idempotencyKey,
		hex.EncodeToString(sum[:]),
	}, "\n")
}

// Sign returns the lowercase hex HMAC-SHA256 of sts under secret.
func Sign(secret []byte, sts string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(sts))
	return hex.EncodeToString(m.Sum(nil))
}

// NewNonce returns 16 random bytes, hex encoded.
func NewNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	return hex.EncodeToString(b)
}

// equalHex compares two hex MACs in constant time.
func equalHex(a, b string) bool {
	da, err1 := hex.DecodeString(a)
	db, err2 := hex.DecodeString(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return hmac.Equal(da, db)
}
