package main

import (
	"context"
	"embed"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"wol/internal/config"
	"wol/internal/db"
	"wol/internal/handler"
)

//go:embed web/templates/*.html web/static/*
var webFS embed.FS

// version 是程序版本号；正式发布时由 CI 通过 -ldflags "-X main.version=..." 注入。
var version = "dev"

func main() {
	cfg := config.Load()

	log.Printf("Wake-on-LAN 管理后台 %s", version)
	log.Printf("数据文件(JSON): %s", cfg.DBPath)

	store, err := db.Open(cfg)
	if err != nil {
		log.Fatalf("初始化数据文件失败: %v", err)
	}

	if store.DefaultAdminCreated() {
		// 不在日志中打印明文密码，避免被日志采集系统长期留存。
		log.Printf("首次启动已创建默认管理员账号: %s（初始密码为默认口令或 WOOL_DEFAULT_PASSWORD，请立即登录后修改）",
			cfg.DefaultAdmin)
	}

	// JWT 密钥优先级：环境变量 WOOL_JWT_SECRET > 数据文件 server.jwt_secret
	// （数据文件中没有且环境变量未设置时，Open 已自动生成并写回文件）。
	secret := cfg.JWTSecret
	secretSource := "环境变量 WOOL_JWT_SECRET"
	if secret == "" {
		secret = store.JWTSecret()
		secretSource = "数据文件 server.jwt_secret（首次自动生成）"
	}
	if secret == "" {
		log.Fatal("无法确定 JWT 密钥：环境变量与数据文件均为空")
	}
	cfg.JWTSecret = secret
	log.Printf("JWT 密钥来源: %s", secretSource)

	// 监听地址优先级：环境变量 WOOL_LISTEN_ADDR > 数据文件 server.listen > 默认值。
	listen := cfg.ListenAddr
	source := "环境变量 WOOL_LISTEN_ADDR"
	if listen == "" {
		listen = store.ListenAddr()
		source = "数据文件 server.listen"
	}
	if listen == "" {
		listen = config.DefaultListenAddr
		source = "内置默认值"
	}
	// 允许在数据文件里只写端口号（如 "25352"）。
	if !strings.Contains(listen, ":") && isAllDigits(listen) {
		listen = ":" + listen
	}

	log.Printf("监听地址: %s（来源：%s）", listen, source)

	h, err := handler.New(store, cfg)
	if err != nil {
		log.Fatalf("初始化 HTTP 处理器失败: %v", err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux, webFS)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Addr:              listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		// 所有请求上下文继承信号 ctx：收到 SIGTERM 时立即取消在途请求，
		// 让批量唤醒等长请求尽快退出，而不是等 5s 关闭超时后被硬截断。
		BaseContext: func(net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	log.Printf("Wake-on-LAN 管理后台已启动，监听 %s", listen)
	log.Printf("打开浏览器访问: %s", browseURL(listen))

	select {
	case <-ctx.Done():
		// 在主协程同步等待 Shutdown 排空在途请求，确保优雅关闭真正生效。
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("优雅关闭超时: %v", err)
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("服务启动失败: %v", err)
		}
	}
}

// isAllDigits 判断字符串是否为非空纯数字。
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// browseURL 根据监听地址生成可访问的浏览器 URL。
func browseURL(listen string) string {
	if host, port, err := net.SplitHostPort(listen); err == nil {
		// 监听在通配地址时，本机浏览器应访问 localhost 而不是 0.0.0.0 / [::]。
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "localhost"
		}
		return "http://" + net.JoinHostPort(host, port) + "/"
	}
	if strings.HasPrefix(listen, ":") {
		return "http://localhost" + listen + "/"
	}
	return "http://" + listen + "/"
}
