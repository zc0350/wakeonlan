package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"wol/internal/auth"
	"wol/internal/config"
	"wol/internal/db"
	"wol/internal/model"
)

// 用于在请求上下文中保存当前登录管理员信息的键。
type ctxKey string

const (
	ctxAdminID  ctxKey = "admin_id"
	ctxUsername ctxKey = "username"
)

const (
	// maxBodyBytes 限制单个 JSON 请求体大小，防止超大请求耗尽内存。
	maxBodyBytes = 1 << 20 // 1 MiB
	// minJWTSecretBytes 是 JWT 密钥的最小长度（字符/字节），过短密钥一律拒绝启动。
	minJWTSecretBytes = 32
	// maxUsernameBytes 是新建管理员用户名的长度上限（与 Store 层校验保持一致）。
	maxUsernameBytes = model.MaxUsernameBytes
	// maxLoginFails / maxPwdFails / loginLockout 控制密码猜测失败限速。
	maxLoginFails = 5
	maxPwdFails   = 5
	loginLockout  = 60 * time.Second
	// maxIPLoginFails 限制单个 IP 在锁定期内的总失败次数，防止轮换用户名爆破。
	maxIPLoginFails = 20
	// maxFailBuckets 限制失败计数桶数量，避免无界内存增长。
	maxFailBuckets = 2000
)

type failBucket struct {
	count    int
	until    time.Time
	lastFail time.Time
}

// Handler 持有依赖并对外提供 HTTP 处理能力。
type Handler struct {
	store          *db.Store
	secret         string
	loginMu        sync.Mutex
	loginFails     map[string]*failBucket
	trustedProxies []netip.Prefix
}

// New 创建一个 Handler。JWT 密钥必须长度足够且由配置或数据文件确定，不使用兜底弱密钥。
func New(store *db.Store, cfg *config.Config) (*Handler, error) {
	if len(cfg.JWTSecret) < minJWTSecretBytes {
		return nil, fmt.Errorf("JWT 密钥长度不足 %d 字节，拒绝以不安全密钥启动", minJWTSecretBytes)
	}
	proxies, err := parseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	return &Handler{
		store:          store,
		secret:         cfg.JWTSecret,
		loginFails:     make(map[string]*failBucket),
		trustedProxies: proxies,
	}, nil
}

func parseTrustedProxies(items []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("无效的可信代理网段 %q: %w", s, err)
			}
			// 统一把 IPv4-mapped IPv6 网段（如 ::ffff:10.0.0.0/104）转换为对应的 IPv4 网段，
			// 因为 clientIP 会把请求地址 Unmap 成 IPv4，否则配置的网段永远匹配不上。
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					return nil, fmt.Errorf("无效的可信代理网段 %q: IPv4 映射网段前缀长度不能小于 /96", s)
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("无效的可信代理地址 %q: %w", s, err)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// RegisterRoutes 注册所有路由。webFS 为内嵌的 web 资源。
func (h *Handler) RegisterRoutes(mux *http.ServeMux, webFS fs.FS) {
	route := func(pattern string, fn http.HandlerFunc) {
		mux.HandleFunc(pattern, h.securityHeaders(fn))
	}
	authed := func(pattern string, fn http.HandlerFunc) {
		mux.HandleFunc(pattern, h.securityHeaders(h.authRequired(fn)))
	}

	// 认证相关
	route("POST /api/login", h.login)
	route("POST /api/logout", h.logout)
	authed("GET /api/me", h.me)

	// 设备相关（均需登录）
	authed("GET /api/devices", h.listDevices)
	authed("POST /api/devices", h.createDevice)
	authed("POST /api/devices/batch", h.batchCreateDevices)
	authed("PUT /api/devices/{id}", h.updateDevice)
	authed("DELETE /api/devices/{id}", h.deleteDevice)
	authed("POST /api/devices/{id}/wake", h.wakeDevice)
	authed("POST /api/devices/wake", h.wakeDevices)

	// 局域网扫描（需登录）
	authed("GET /api/lan/scan", h.scanLAN)

	// 管理员相关（均需登录）
	authed("GET /api/admins", h.listAdmins)
	authed("POST /api/admins", h.createAdmin)
	authed("DELETE /api/admins/{id}", h.deleteAdmin)
	authed("PUT /api/admins/{id}/password", h.setAdminPassword)
	authed("PUT /api/admins/me/password", h.changeOwnPassword)

	// 静态资源与页面（静态目录禁止目录列表）
	sub, err := fs.Sub(webFS, "web/static")
	if err == nil {
		fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(sub)))
		mux.Handle("/static/", h.securityHeaders(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/") {
				http.NotFound(w, r)
				return
			}
			fileServer.ServeHTTP(w, r)
		}))
	}
	route("GET /login", h.servePage(webFS, "web/templates/login.html"))
	route("GET /{$}", h.servePage(webFS, "web/templates/index.html"))
}

// ---------- 辅助函数 ----------

func (h *Handler) securityHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")

		// 防御跨站状态变更请求（SameSite=Lax 之外的补充）。
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !h.validOrigin(r) {
				writeError(w, http.StatusForbidden, "非法的请求来源")
				return
			}
		}
		next(w, r)
	}
}

// requestScheme 推导请求的对外 scheme。仅当直连地址属于可信代理（WOOL_TRUSTED_PROXIES）时，
// 才从右向左采信 X-Forwarded-Proto 中首个合法值，与 clientIP 的信任模型保持一致。
func (h *Handler) requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	remote := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if addr, err := netip.ParseAddr(remote); err == nil && h.isTrustedProxy(addr.Unmap()) {
		for _, raw := range r.Header.Values("X-Forwarded-Proto") {
			parts := strings.Split(raw, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				p := strings.ToLower(strings.TrimSpace(parts[i]))
				if p == "http" || p == "https" {
					return p
				}
			}
		}
	}
	return "http"
}

func (h *Handler) validOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // 允许 curl/脚本客户端调用 API
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return strings.EqualFold(u.Host, r.Host) && strings.EqualFold(u.Scheme, h.requestScheme(r))
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v interface{}) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// 拒绝 JSON 文档之后的尾随内容。
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return errors.New("请求体包含多余内容")
		}
		return err
	}
	return nil
}

func adminID(r *http.Request) int64 {
	if v, ok := r.Context().Value(ctxAdminID).(int64); ok {
		return v
	}
	return 0
}

func username(r *http.Request) string {
	if v, ok := r.Context().Value(ctxUsername).(string); ok {
		return v
	}
	return ""
}

// tokensFromRequest 返回请求中可能携带的令牌（Cookie 优先，其次 Bearer）。
func (h *Handler) tokensFromRequest(r *http.Request) []string {
	var tokens []string
	if c, err := r.Cookie("token"); err == nil && c.Value != "" {
		tokens = append(tokens, c.Value)
	}
	if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
		if t := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer ")); t != "" {
			tokens = append(tokens, t)
		}
	}
	return tokens
}

// authRequired 逐个尝试请求携带的令牌，校验签名、有效期、管理员存在性与令牌版本，
// 任一有效即放行（避免失效 Cookie 遮蔽有效 Bearer），并把管理员信息注入上下文。
func (h *Handler) authRequired(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, token := range h.tokensFromRequest(r) {
			claims, err := auth.ParseToken(h.secret, token)
			if err != nil {
				continue
			}
			if !h.store.VerifyAdminToken(claims.AdminID, claims.TokenVersion) {
				continue
			}
			ctx := context.WithValue(r.Context(), ctxAdminID, claims.AdminID)
			ctx = context.WithValue(ctx, ctxUsername, claims.Username)
			next(w, r.WithContext(ctx))
			return
		}
		writeError(w, http.StatusUnauthorized, "未登录或登录已过期")
	}
}

// servePage 返回一个直接输出内嵌 HTML 页面的处理器。
func (h *Handler) servePage(webFS fs.FS, path string) http.HandlerFunc {
	data, err := fs.ReadFile(webFS, path)
	if err != nil {
		return func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "页面资源缺失", http.StatusInternalServerError)
		}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	}
}

// ---------- 登录与改密限速 ----------

// clientIP 返回请求的真实客户端 IP。仅当直连地址属于可信代理（WOOL_TRUSTED_PROXIES）时
// 才从右向左解析 X-Forwarded-For 并跳过可信代理，避免任意客户端伪造头部绕过限速。
func (h *Handler) clientIP(r *http.Request) string {
	remote := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	addr, err := netip.ParseAddr(remote)
	if err != nil {
		return remote
	}
	addr = addr.Unmap()
	if !h.isTrustedProxy(addr) {
		return addr.String()
	}
	values := r.Header.Values("X-Forwarded-For")
	for i := len(values) - 1; i >= 0; i-- {
		parts := strings.Split(values[i], ",")
		for j := len(parts) - 1; j >= 0; j-- {
			cand, err := netip.ParseAddr(strings.TrimSpace(parts[j]))
			if err != nil {
				continue
			}
			cand = cand.Unmap()
			if h.isTrustedProxy(cand) {
				continue
			}
			return cand.String()
		}
	}
	return addr.String()
}

func (h *Handler) isTrustedProxy(addr netip.Addr) bool {
	for _, p := range h.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// rateLimitIP 返回用于限速桶的 IP 键：IPv4 按单个地址，IPv6 按 /64 前缀聚合，
// 避免攻击者通过更换 IPv6 地址后缀绕过限速。
func (h *Handler) rateLimitIP(r *http.Request) string {
	ip := h.clientIP(r)
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func (h *Handler) loginKey(r *http.Request, username string) string {
	// 用户名大小写不敏感且长度不受信任：归一化后取摘要，保证 key 定长。
	normalized := strings.ToLower(strings.TrimSpace(username))
	sum := sha256.Sum256([]byte(normalized))
	return "login|" + h.rateLimitIP(r) + "|" + hex.EncodeToString(sum[:])
}

func (h *Handler) loginIPKey(r *http.Request) string {
	return "ip|" + h.rateLimitIP(r)
}

func (h *Handler) passwordKey(r *http.Request, adminID int64) string {
	return "pwd|" + h.rateLimitIP(r) + "|" + strconv.FormatInt(adminID, 10)
}

func bucketLocked(b *failBucket, now time.Time) bool {
	return b != nil && !b.until.IsZero() && now.Before(b.until)
}

// pruneFailsLocked 清理已过期或超过计数窗口的失败桶，并在桶数量达到上限时淘汰非本次使用的桶，
// 确保新的失败永远能被记录，限速不会因表满或永久累计而失效。调用方必须持有 h.loginMu。
func (h *Handler) pruneFailsLocked(now time.Time, keep ...string) {
	protected := make(map[string]bool, len(keep))
	for _, k := range keep {
		protected[k] = true
	}
	// 无论是否达到上限都清理过期桶与窗口外的未锁定计数，避免历史偶发失败跨天累积。
	for k, e := range h.loginFails {
		if protected[k] {
			continue
		}
		if e == nil {
			delete(h.loginFails, k)
			continue
		}
		if !e.until.IsZero() {
			if !now.Before(e.until) {
				delete(h.loginFails, k)
			}
			continue
		}
		if !e.lastFail.IsZero() && now.Sub(e.lastFail) > loginLockout {
			delete(h.loginFails, k)
		}
	}
	for len(h.loginFails) >= maxFailBuckets {
		var victim string
		for k := range h.loginFails {
			if !protected[k] {
				victim = k
				break
			}
		}
		if victim == "" {
			return
		}
		delete(h.loginFails, victim)
	}
}

// consumeFailLocked 在锁内原子检查并预留一次失败计数，消除检查与计数之间的竞态。
// 失败计数只在 loginLockout 时间窗口内累计；达到阈值时进入 lockout。调用方必须持有 h.loginMu。
func (h *Handler) consumeFailLocked(now time.Time, key string, maxFails int, lockout time.Duration) bool {
	e := h.loginFails[key]
	if e == nil {
		e = &failBucket{}
		h.loginFails[key] = e
	} else if !e.until.IsZero() && !now.Before(e.until) {
		// 锁定已过期，重新开始计数。
		e.count = 0
		e.until = time.Time{}
		e.lastFail = time.Time{}
	} else if e.until.IsZero() && !e.lastFail.IsZero() && now.Sub(e.lastFail) > loginLockout {
		// 未锁定但上一次失败已超出计数窗口，重新开始计数。
		e.count = 0
	}
	if bucketLocked(e, now) {
		return false
	}
	e.count++
	e.lastFail = now
	if e.count >= maxFails {
		e.until = now.Add(lockout)
		e.count = 0
	}
	return true
}

// loginAttemptAllowed 原子校验「IP+用户名」与「IP 总次数」两个限速桶，并预留本次计数。
// 密码校验成功后需用 clearLoginFails 回滚预留。
func (h *Handler) loginAttemptAllowed(key, ipKey string) bool {
	now := time.Now()
	h.loginMu.Lock()
	defer h.loginMu.Unlock()
	h.pruneFailsLocked(now, key, ipKey)
	if bucketLocked(h.loginFails[key], now) || bucketLocked(h.loginFails[ipKey], now) {
		return false
	}
	h.consumeFailLocked(now, key, maxLoginFails, loginLockout)
	h.consumeFailLocked(now, ipKey, maxIPLoginFails, loginLockout)
	return true
}

// passwordAttemptAllowed 原子校验「修改自己密码」的失败次数，并预留本次计数。
func (h *Handler) passwordAttemptAllowed(key string) bool {
	now := time.Now()
	h.loginMu.Lock()
	defer h.loginMu.Unlock()
	h.pruneFailsLocked(now, key)
	return h.consumeFailLocked(now, key, maxPwdFails, loginLockout)
}

// clearLoginFails 回滚成功校验所对应的预留计数（不会清除已进入锁定的桶）。
func (h *Handler) clearLoginFails(keys ...string) {
	h.loginMu.Lock()
	defer h.loginMu.Unlock()
	for _, key := range keys {
		if e := h.loginFails[key]; e != nil && e.until.IsZero() && e.count > 0 {
			e.count--
			if e.count == 0 {
				delete(h.loginFails, key)
			}
		}
	}
}

// ---------- 认证接口 ----------

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, badRequestStatus(err), "请求格式错误")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "用户名和密码不能为空")
		return
	}
	key := h.loginKey(r, req.Username)
	ipKey := h.loginIPKey(r)
	if !h.loginAttemptAllowed(key, ipKey) {
		writeError(w, http.StatusTooManyRequests, "登录失败次数过多，请稍后再试")
		return
	}
	// bcrypt 只支持最多 72 字节密码，超长输入不可能匹配任何账号；
	// 仍需计入上面的失败预留，避免无限发送超长密码绕过限速。
	if len(req.Password) > maxPasswordBytes {
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	admin, version, err := h.store.Authenticate(req.Username, req.Password)
	if err != nil {
		if errors.Is(err, db.ErrAuthFailed) {
			writeError(w, http.StatusUnauthorized, "用户名或密码错误")
			return
		}
		h.clearLoginFails(key, ipKey)
		writeError(w, http.StatusInternalServerError, "登录失败")
		return
	}
	h.clearLoginFails(key, ipKey)

	token, err := auth.GenerateToken(h.secret, admin.ID, admin.Username, version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成令牌失败")
		return
	}
	secure := h.requestScheme(r) == "https"
	http.SetCookie(w, &http.Cookie{
		Name:     "token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(auth.TokenTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"token":    token,
		"username": admin.Username,
	})
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	// 同时检查 Cookie 与 Bearer：无效 Cookie 不得掩盖有效 Bearer。
	// 只有令牌版本与管理员当前版本一致的“有效会话令牌”才允许递增版本，
	// 防止已失效的旧令牌反复退出、踢掉管理员当前的新会话。
	bumped := make(map[int64]bool)
	for _, token := range h.tokensFromRequest(r) {
		claims, err := auth.ParseToken(h.secret, token)
		if err != nil || bumped[claims.AdminID] {
			continue
		}
		revoked, err := h.store.RevokeAdminToken(claims.AdminID, claims.TokenVersion)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "退出登录失败，请稍后重试")
			return
		}
		if revoked {
			bumped[claims.AdminID] = true
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "token",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"message": "已退出登录"})
}

func (h *Handler) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"id":       adminID(r),
		"username": username(r),
	})
}

func badRequestStatus(err error) int {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}
