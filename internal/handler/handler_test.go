package handler

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"wol/internal/config"
	"wol/internal/db"
	"wol/internal/model"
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

func TestInvalidCookieDoesNotShadowBearer(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.AddCookie(&http.Cookie{Name: "token", Value: "stale-invalid-token"})
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid bearer shadowed by invalid cookie: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestStaleTokenLogoutDoesNotInvalidateNewSession(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok1 := loginToken(t, mux, "admin", "admin123")
	if rec := doRequest(t, mux, http.MethodPost, "/api/logout", "", tok1, ""); rec.Code != http.StatusOK {
		t.Fatalf("logout tok1 status %d", rec.Code)
	}
	tok2 := loginToken(t, mux, "admin", "admin123")
	// 已失效的旧令牌再次调用 logout 不得递增版本、踢掉新会话。
	if rec := doRequest(t, mux, http.MethodPost, "/api/logout", "", tok1, ""); rec.Code != http.StatusOK {
		t.Fatalf("logout stale token status %d", rec.Code)
	}
	if rec := doRequest(t, mux, http.MethodGet, "/api/me", "", tok2, ""); rec.Code != http.StatusOK {
		t.Fatalf("new session invalidated by stale token logout: status=%d", rec.Code)
	}
}

func TestDeviceBroadcastMustBeIPv4Literal(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	rec := doRequest(t, mux, http.MethodPost, "/api/devices",
		`{"name":"PC","mac":"aa:bb:cc:dd:ee:ff","broadcast":"example.com"}`, tok, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("hostname broadcast status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	rec = doRequest(t, mux, http.MethodPost, "/api/devices",
		`{"name":"PC","mac":"aa:bb:cc:dd:ee:ff","broadcast":"192.168.1.255"}`, tok, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("ipv4 broadcast status %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var dev struct {
		Broadcast string `json:"broadcast"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &dev)
	if dev.Broadcast != "192.168.1.255" {
		t.Fatalf("broadcast = %q, want 192.168.1.255", dev.Broadcast)
	}
}

func TestJSONTrailingDataRejected(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	rec := doRequest(t, mux, http.MethodPost, "/api/login",
		`{"username":"admin","password":"admin123"} {"extra":1}`, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON status %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestShortJWTSecretRejected(t *testing.T) {
	cfg := &config.Config{
		DBPath:       filepath.Join(t.TempDir(), "wol.json"),
		DefaultAdmin: "admin",
		JWTSecret:    "too-short",
	}
	store, err := db.Open(&config.Config{DBPath: cfg.DBPath, DefaultAdmin: "admin", DefaultPassword: "admin123"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(store, cfg); err == nil {
		t.Fatal("expected short JWT secret to be rejected")
	}
}

func TestAdminUsernameLengthLimit(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	body := `{"username":"` + strings.Repeat("a", maxUsernameBytes+1) + `","password":"pass1234"}`
	rec := doRequest(t, mux, http.MethodPost, "/api/admins", body, tok, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("long username status %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestLoginRejectsOverlongPassword(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	rec := doRequest(t, mux, http.MethodPost, "/api/login",
		`{"username":"admin","password":"`+strings.Repeat("p", 100)+`"}`, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("overlong password status %d, want 401", rec.Code)
	}
}

func TestTrustedProxyClientIPAndIPv6Aggregation(t *testing.T) {
	h, _, _ := newTestHandler(t)
	// 未配置可信代理时忽略 X-Forwarded-For。
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := h.clientIP(req); got != "203.0.113.10" {
		t.Fatalf("untrusted XFF accepted: %s", got)
	}
	// 直连为可信代理时，从右向左取首个非可信地址。
	h.trustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "10.0.0.1:999"
	req2.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9")
	if got := h.clientIP(req2); got != "203.0.113.9" {
		t.Fatalf("trusted proxy clientIP = %s, want 203.0.113.9", got)
	}
	// IPv6 按 /64 聚合限速键。
	mk := func(remote string) string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "[" + remote + "]:1234"
		return h.rateLimitIP(r)
	}
	if a, b := mk("2001:db8:1:2::1"), mk("2001:db8:1:2::abcd"); a != b {
		t.Fatalf("IPv6 /64 not aggregated: %s vs %s", a, b)
	}
	if a, b := mk("2001:db8:1:2::1"), mk("2001:db8:1:3::1"); a == b {
		t.Fatalf("different IPv6 /64 prefixes aggregated: %s", a)
	}
}

func TestFailBucketWindowExpires(t *testing.T) {
	h := &Handler{loginFails: make(map[string]*failBucket)}
	now := time.Now()
	h.loginMu.Lock()
	defer h.loginMu.Unlock()

	for i := 0; i < maxLoginFails-1; i++ {
		if !h.consumeFailLocked(now, "k", maxLoginFails, loginLockout) {
			t.Fatal("unexpected rejection before reaching threshold")
		}
	}
	if h.loginFails["k"].count != maxLoginFails-1 {
		t.Fatalf("count = %d, want %d", h.loginFails["k"].count, maxLoginFails-1)
	}
	later := now.Add(loginLockout + time.Second)
	h.pruneFailsLocked(later)
	if _, ok := h.loginFails["k"]; ok {
		t.Fatal("expired unlocked failure bucket was not pruned")
	}

	// 计数窗口外的旧失败不得把本次失败累计成锁定。
	for i := 0; i < maxLoginFails-1; i++ {
		h.consumeFailLocked(now, "k2", maxLoginFails, loginLockout)
	}
	if !h.consumeFailLocked(later, "k2", maxLoginFails, loginLockout) {
		t.Fatal("unexpected rejection")
	}
	b := h.loginFails["k2"]
	if b.count != 1 || !b.until.IsZero() {
		t.Fatalf("old failures were carried into new window: count=%d until=%v", b.count, b.until)
	}
}

func TestTrustedProxyMappedCIDRNormalized(t *testing.T) {
	prefixes, err := parseTrustedProxies([]string{"::ffff:10.0.0.0/104"})
	if err != nil {
		t.Fatal(err)
	}
	if len(prefixes) != 1 || prefixes[0].String() != "10.0.0.0/8" {
		t.Fatalf("mapped CIDR normalized to %v, want 10.0.0.0/8", prefixes)
	}
	if _, err := parseTrustedProxies([]string{"::ffff:0:0/64"}); err == nil {
		t.Fatal("expected error for IPv4-mapped prefix shorter than /96")
	}
	h := &Handler{trustedProxies: prefixes}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.1.2.3:456"
	req.Header.Set("X-Forwarded-For", "203.0.113.77")
	if got := h.clientIP(req); got != "203.0.113.77" {
		t.Fatalf("normalized trusted proxy CIDR not applied: got %s", got)
	}
}

func TestBatchWakeCancelledReportsError(t *testing.T) {
	h, _, store := newTestHandler(t)
	if _, err := store.CreateDevice(&model.Device{
		Name:      "PC",
		MAC:       "AA:BB:CC:DD:EE:FF",
		Broadcast: "127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/api/devices/wake", strings.NewReader(`{"ids":[1]}`))
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	h.wakeDevices(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Results []wakeResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 1 || out.Results[0].Error == "" {
		t.Fatalf("cancelled batch wake did not report error: %+v", out)
	}
}

func TestStaticDirectoryListingDisabled(t *testing.T) {
	h, _, _ := newTestHandler(t)
	fsys := fstest.MapFS{
		"web/templates/index.html": &fstest.MapFile{Data: []byte("<html></html>")},
		"web/templates/login.html": &fstest.MapFile{Data: []byte("<html></html>")},
		"web/static/a.txt":         &fstest.MapFile{Data: []byte("ok")},
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux, fsys)
	rec := doRequest(t, mux, http.MethodGet, "/static/", "", "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/static/ status %d, want 404", rec.Code)
	}
	rec = doRequest(t, mux, http.MethodGet, "/static/a.txt", "", "", "")
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("/static/a.txt status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestOriginSchemeValidation(t *testing.T) {
	body := `{"username":"admin","password":"wrong"}`
	originStatus := func(origin string, tlsConn bool, remote string, proto string, trusted []netip.Prefix) int {
		h, mux, _ := newTestHandler(t)
		h.trustedProxies = trusted
		req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
		req.Host = "wol.local"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		if tlsConn {
			req.TLS = &tls.ConnectionState{}
		}
		if remote != "" {
			req.RemoteAddr = remote
		}
		if proto != "" {
			req.Header.Set("X-Forwarded-Proto", proto)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	// HTTP 服务：仅允许 http Origin。
	if got := originStatus("https://wol.local", false, "", "", nil); got != http.StatusForbidden {
		t.Fatalf("cross-scheme origin status = %d, want 403", got)
	}
	if got := originStatus("http://wol.local", false, "", "", nil); got != http.StatusUnauthorized {
		t.Fatalf("same-scheme origin status = %d, want 401", got)
	}
	// HTTPS 直连：仅允许 https Origin。
	if got := originStatus("http://wol.local", true, "", "", nil); got != http.StatusForbidden {
		t.Fatalf("TLS with http origin status = %d, want 403", got)
	}
	if got := originStatus("https://wol.local", true, "", "", nil); got != http.StatusUnauthorized {
		t.Fatalf("TLS with https origin status = %d, want 401", got)
	}
	// 可信代理声明 https 时接受 https Origin；不可信客户端伪造 X-Forwarded-Proto 无效。
	proxy := []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")}
	if got := originStatus("https://wol.local", false, "10.0.0.2:1234", "https", proxy); got != http.StatusUnauthorized {
		t.Fatalf("trusted proxy https origin status = %d, want 401", got)
	}
	if got := originStatus("https://wol.local", false, "203.0.113.9:1234", "https", proxy); got != http.StatusForbidden {
		t.Fatalf("untrusted X-Forwarded-Proto accepted: status=%d", got)
	}
}

func TestOverlongPasswordCountedInRateLimit(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	long := `{"username":"admin","password":"` + strings.Repeat("p", 100) + `"}`
	for i := 0; i < maxLoginFails; i++ {
		if rec := doRequest(t, mux, http.MethodPost, "/api/login", long, "", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("overlong password attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}
	if rec := doRequest(t, mux, http.MethodPost, "/api/login",
		`{"username":"admin","password":"admin123"}`, "", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after overlong password attempts, got %d", rec.Code)
	}
}

func TestSecureCookieRequiresTrustedProxy(t *testing.T) {
	body := `{"username":"admin","password":"admin123"}`
	login := func(h *Handler, mux http.Handler) *http.Response {
		req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login status %d: %s", rec.Code, rec.Body.String())
		}
		return rec.Result()
	}
	h1, mux1, _ := newTestHandler(t)
	res1 := login(h1, mux1)
	for _, c := range res1.Cookies() {
		if c.Name == "token" && c.Secure {
			t.Fatal("untrusted X-Forwarded-Proto set Secure cookie")
		}
	}
	h2, mux2, _ := newTestHandler(t)
	h2.trustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
	res2 := login(h2, mux2)
	secure := false
	for _, c := range res2.Cookies() {
		if c.Name == "token" && c.Secure {
			secure = true
		}
	}
	if !secure {
		t.Fatal("trusted proxy X-Forwarded-Proto=https did not set Secure cookie")
	}
}

func TestDeviceFieldLengthLimits(t *testing.T) {
	_, mux, _ := newTestHandler(t)
	tok := loginToken(t, mux, "admin", "admin123")
	longName := `{"name":"` + strings.Repeat("n", model.MaxNameBytes+1) + `","mac":"aa:bb:cc:dd:ee:01"}`
	if rec := doRequest(t, mux, http.MethodPost, "/api/devices", longName, tok, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("long name status = %d, want 400", rec.Code)
	}
	longNotes := `{"name":"PC","mac":"aa:bb:cc:dd:ee:01","notes":"` + strings.Repeat("x", model.MaxNotesBytes+1) + `"}`
	if rec := doRequest(t, mux, http.MethodPost, "/api/devices", longNotes, tok, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("long notes status = %d, want 400", rec.Code)
	}
	batchLong := `{"items":[{"name":"` + strings.Repeat("n", model.MaxNameBytes+1) + `","mac":"aa:bb:cc:dd:ee:01"}]}`
	if rec := doRequest(t, mux, http.MethodPost, "/api/devices/batch", batchLong, tok, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("batch long name status = %d, want 400", rec.Code)
	}
	ok := `{"name":"` + strings.Repeat("n", model.MaxNameBytes) + `","mac":"aa:bb:cc:dd:ee:01","notes":"` + strings.Repeat("x", model.MaxNotesBytes) + `"}`
	if rec := doRequest(t, mux, http.MethodPost, "/api/devices", ok, tok, ""); rec.Code != http.StatusCreated {
		t.Fatalf("boundary-length device status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
}
