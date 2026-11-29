package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests drive the real inbound proxy (Start) so they cover the call
// site's choice of whether to forward Authorization, not just the helper.

type headerRecorder struct {
	mu   sync.Mutex
	last http.Header
}

func (h *headerRecorder) get() http.Header {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.last
}

func startUserApp(t *testing.T) (*headerRecorder, string) {
	t.Helper()
	rec := &headerRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.last = r.Header.Clone()
		rec.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	return rec, port
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// startInbound starts the proxy built by mk on a free port and returns its base URL.
func startInbound(t *testing.T, mk func(listenAddr string) *InboundProxy) string {
	t.Helper()
	addr := freeAddr(t)
	ip := mk(addr)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go ip.Start(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			return "http://" + addr
		}
		if time.Now().After(deadline) {
			t.Fatalf("inbound proxy did not start: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func inlineRSAJWKS(t *testing.T) (*rsa.PrivateKey, *JWKSCache) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return priv, &JWKSCache{
		keys:      map[string]*rsa.PublicKey{"test": &priv.PublicKey},
		edKeys:    map[string]ed25519.PublicKey{},
		fetchedAt: time.Now(),
		ttl:       time.Hour,
		url:       "inline",
		client:    &http.Client{},
	}
}

func signRS256(t *testing.T, priv *rsa.PrivateKey, payloadJSON string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"test"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	in := header + "." + payload
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func doInbound(t *testing.T, method, url string, headers map[string]string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s: status %d, want 200", method, url, resp.StatusCode)
	}
}

func TestInbound_PublicMode_ForwardsCallerAuthorization(t *testing.T) {
	rec, port := startUserApp(t)
	base := startInbound(t, func(addr string) *InboundProxy {
		return NewInboundProxy(addr, port, NewInboundAuth("public", "", "https://api.1claw.co"), nil, "", "", NewActivityTracker())
	})

	doInbound(t, "GET", base+"/api/thing", map[string]string{
		"Authorization":    "Bearer callers-own-token",
		"X-Forwarded-For":  "1.2.3.4",
		"X-Real-Ip":        "5.6.7.8",
		"X-Shroud-Api-Key": "sk-secret",
		"X-Custom":         "keep-me",
	})

	got := rec.get()
	if v := got.Get("Authorization"); v != "Bearer callers-own-token" {
		t.Errorf("public mode: Authorization = %q, want caller's header unchanged", v)
	}
	if v := got.Get("X-Custom"); v != "keep-me" {
		t.Errorf("X-Custom = %q", v)
	}
	// The reverse proxy appends the sidecar's own peer IP to X-Forwarded-For;
	// the caller's spoofed value must not survive.
	if v := got.Get("X-Forwarded-For"); strings.Contains(v, "1.2.3.4") {
		t.Errorf("public mode: caller X-Forwarded-For leaked: %q", v)
	}
	if v := got.Get("X-Real-Ip"); v != "" {
		t.Errorf("public mode: X-Real-Ip leaked: %q", v)
	}
	if v := got.Get("X-Shroud-Api-Key"); v != "" {
		t.Errorf("public mode: X-Shroud-Api-Key leaked: %q", v)
	}
}

func TestInbound_APIKeyMode_StripsAuthorization(t *testing.T) {
	rec, port := startUserApp(t)
	const key = "ocv_inbound_test_key"
	base := startInbound(t, func(addr string) *InboundProxy {
		return NewInboundProxy(addr, port, NewInboundAuth("api_key", HashAPIKey(key), "https://api.1claw.co"), nil, "", "", NewActivityTracker())
	})

	doInbound(t, "GET", base+"/api/thing", map[string]string{"Authorization": "Bearer " + key})

	if v := rec.get().Get("Authorization"); v != "" {
		t.Errorf("api_key mode: Authorization must be stripped, got %q", v)
	}
}

func TestInbound_JWTMode_StripsAuthorization(t *testing.T) {
	rec, port := startUserApp(t)
	priv, cache := inlineRSAJWKS(t)
	token := signRS256(t, priv, fmt.Sprintf(
		`{"sub":"user:test","exp":%d,"iss":"https://api.1claw.co"}`, time.Now().Add(time.Hour).Unix()))
	base := startInbound(t, func(addr string) *InboundProxy {
		auth := NewInboundAuth("jwt", "", "https://api.1claw.co").WithJWKSCache(cache)
		return NewInboundProxy(addr, port, auth, nil, "", "", NewActivityTracker())
	})

	doInbound(t, "GET", base+"/api/thing", map[string]string{"Authorization": "Bearer " + token})

	if v := rec.get().Get("Authorization"); v != "" {
		t.Errorf("jwt mode: Authorization must be stripped, got %q", v)
	}
}

// The chat route authenticates with a 1claw runtime-chat JWT even when the
// runtime is public, so Authorization there is ours and must still be stripped.
func TestInbound_PublicMode_ChatRouteStripsAuthorization(t *testing.T) {
	rec, port := startUserApp(t)
	priv, cache := inlineRSAJWKS(t)
	token := signRS256(t, priv, fmt.Sprintf(
		`{"sub":"user:test","aud":"runtime-chat","runtime_id":"rt-1","exp":%d}`, time.Now().Add(time.Hour).Unix()))
	base := startInbound(t, func(addr string) *InboundProxy {
		ip := NewInboundProxy(addr, port, NewInboundAuth("public", "", "https://api.1claw.co"), nil, "", "", NewActivityTracker())
		ip.jwksCache = cache
		ip.runtimeID = "rt-1"
		return ip
	})

	doInbound(t, "POST", base+"/v1/chat/completions", map[string]string{"Authorization": "Bearer " + token})

	if v := rec.get().Get("Authorization"); v != "" {
		t.Errorf("chat route in public mode: Authorization must be stripped, got %q", v)
	}
}

func TestForwardsCallerAuthorization_OnlyPublic(t *testing.T) {
	for mode, want := range map[string]bool{
		"public":  true,
		"api_key": false,
		"jwt":     false,
		"":        false,
		"Public":  false,
		"none":    false,
	} {
		if got := forwardsCallerAuthorization(mode); got != want {
			t.Errorf("forwardsCallerAuthorization(%q) = %v, want %v", mode, got, want)
		}
	}
}
