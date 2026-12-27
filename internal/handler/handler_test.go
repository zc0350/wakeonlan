package handler

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"wol/internal/config"
	"wol/internal/db"
)

func newTestHandler(t *testing.T) (*Handler, http.Handler, *db.Store) {
	t.Helper()
	cfg := &config.Config{
		DBPath:          filepath.Join(t.TempDir(), "wol.json"),
		DefaultAdmin:    "admin",
		DefaultPassword: "admin123",
	}
	store, err := db.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.JWTSecret = "test-secret-at-least-32-bytes-long"
	h, err := New(store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux, embed.FS{})
	return h, mux, store
}

func doRequest(t *testing.T, mux http.Handler, method, target, body, token, origin string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func loginToken(t *testing.T, mux http.Handler, username, password string) string {
	t.Helper()
	rec := doRequest(t, mux, http.MethodPost, "/api/login",
		`{"username":"`+username+`","password":"`+password+`"}`, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("login status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("login response invalid: %s", rec.Body.String())
	}
	return out.Token
}

func TestLoginLogoutInvalidatesToken(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	if rec := doRequest(t, mux, http.MethodGet, "/api/me", "", tok, ""); rec.Code != http.StatusOK {
		t.Fatalf("me status %d", rec.Code)
	}
	if rec := doRequest(t, mux, http.MethodPost, "/api/logout", "", tok, ""); rec.Code != http.StatusOK {
		t.Fatalf("logout status %d", rec.Code)
	}
	if rec := doRequest(t, mux, http.MethodGet, "/api/me", "", tok, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old token still valid after logout: %d", rec.Code)
	}
	_ = loginToken(t, mux, "admin", "admin123")
}

func TestPasswordChangeInvalidatesToken(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	body := `{"old_password":"admin123","new_password":"newpass123"}`
	rec := doRequest(t, mux, http.MethodPut, "/api/admins/me/password", body, tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("change password status %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doRequest(t, mux, http.MethodGet, "/api/me", "", tok, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old token still valid after password change: %d", rec.Code)
	}
}

func TestDeleteLastAdminBlocked(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	rec := doRequest(t, mux, http.MethodDelete, "/api/admins/1", "", tok, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestDeviceMACNormalizationAndDuplicate(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	rec := doRequest(t, mux, http.MethodPost, "/api/devices",
		`{"name":"PC","mac":"aa-bb-cc-dd-ee-ff"}`, tok, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status %d: %s", rec.Code, rec.Body.String())
	}
	var dev struct {
		MAC string `json:"mac"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &dev)
	if dev.MAC != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("MAC not normalized: %s", dev.MAC)
	}
	rec = doRequest(t, mux, http.MethodPost, "/api/devices",
		`{"name":"Dup","mac":"AA:BB:CC:DD:EE:FF"}`, tok, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate status %d, want 409: %s", rec.Code, rec.Body.String())
	}
}

func TestBodyLimitOriginAndScanGuard(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")

	big := `{"username":"` + strings.Repeat("a", 1<<20+10) + `","password":"x"}`
	if rec := doRequest(t, mux, http.MethodPost, "/api/login", big, "", ""); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status %d, want 413", rec.Code)
	}
	if rec := doRequest(t, mux, http.MethodPost, "/api/login",
		`{"username":"admin","password":"bad"}`, "", "https://evil.example"); rec.Code != http.StatusForbidden {
		t.Fatalf("foreign origin status %d, want 403", rec.Code)
	}
	if rec := doRequest(t, mux, http.MethodGet, "/api/lan/scan?cidr=0.0.0.0/0", "", tok, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("huge CIDR status %d, want 400", rec.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	for i := 0; i < maxLoginFails; i++ {
		rec := doRequest(t, mux, http.MethodPost, "/api/login",
			`{"username":"admin","password":"wrong"}`, "", "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status %d", i+1, rec.Code)
		}
	}
	if rec := doRequest(t, mux, http.MethodPost, "/api/login",
		`{"username":"admin","password":"admin123"}`, "", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated failures, got %d", rec.Code)
	}
}

func TestLoginRateLimitConcurrent(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	const n = 20
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := doRequest(t, mux, http.MethodPost, "/api/login",
				`{"username":"admin","password":"wrong"}`, "", "")
			codes[i] = rec.Code
		}(i)
	}
	wg.Wait()
	unauth, limited := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusUnauthorized:
			unauth++
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Fatalf("unexpected status %d", c)
		}
	}
	if unauth != maxLoginFails || limited != n-maxLoginFails {
		t.Fatalf("concurrent login limit bypass: 401=%d 429=%d, want %d/%d",
			unauth, limited, maxLoginFails, n-maxLoginFails)
	}
}

func TestLoginIPRateLimit(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	for i := 0; i < maxIPLoginFails; i++ {
		body := fmt.Sprintf(`{"username":"user%d","password":"wrong"}`, i)
		if rec := doRequest(t, mux, http.MethodPost, "/api/login", body, "", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status %d", i+1, rec.Code)
		}
	}
	if rec := doRequest(t, mux, http.MethodPost, "/api/login",
		`{"username":"admin","password":"admin123"}`, "", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected IP-level 429, got %d", rec.Code)
	}
}

func TestLogoutWithInvalidCookieAndValidBearer(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	req := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	req.AddCookie(&http.Cookie{Name: "token", Value: "invalid-cookie-token"})
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout status %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doRequest(t, mux, http.MethodGet, "/api/me", "", tok, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bearer token still valid after logout: %d", rec.Code)
	}
}

func TestChangeOwnPasswordRateLimit(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	body := `{"old_password":"wrong","new_password":"newpass123"}`
	for i := 0; i < maxPwdFails; i++ {
		if rec := doRequest(t, mux, http.MethodPut, "/api/admins/me/password", body, tok, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d status %d", i+1, rec.Code)
		}
	}
	if rec := doRequest(t, mux, http.MethodPut, "/api/admins/me/password", body, tok, ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on password attempts, got %d", rec.Code)
	}
	_ = loginToken(t, mux, "admin", "admin123")
}

func TestEUI64MACRejected(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	rec := doRequest(t, mux, http.MethodPost, "/api/devices",
		`{"name":"PC","mac":"aa:bb:cc:dd:ee:ff:00:11"}`, tok, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("create EUI-64 MAC status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	rec = doRequest(t, mux, http.MethodPost, "/api/devices/batch",
		`{"items":[{"name":"PC","mac":"aa:bb:cc:dd:ee:ff:00:11"}]}`, tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("batch status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Created int `json:"created"`
		Skipped int `json:"skipped"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Created != 0 || out.Skipped != 1 {
		t.Fatalf("EUI-64 MAC not skipped: %+v", out)
	}
}

func TestCacheControlNoStore(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	rec := doRequest(t, mux, http.MethodGet, "/login", "", "", "")
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}
