package config

import (
	"os"
	"strings"
)

// DefaultListenAddr 是未做任何配置时的默认监听地址。
const DefaultListenAddr = ":25352"

// Config 保存服务的运行时配置，全部可通过环境变量覆盖。
type Config struct {
	DBPath          string   // JSON 数据文件路径（含设备与管理员）
	ListenAddr      string   // HTTP 监听地址；留空表示未通过环境变量设置，将回退到数据文件的 server.listen
	JWTSecret       string   // 用于签发登录令牌的密钥
	DefaultAdmin    string   // 首次启动时创建的管理员用户名
	DefaultPassword string   // 首次启动时创建的管理员密码
	TrustedProxies  []string // 可信反向代理 IP 或 CIDR 列表（仅来自这些地址的请求才解析 X-Forwarded-For）
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// splitEnvList 按逗号拆分环境变量列表，去除空白与空项。
func splitEnvList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Load 从环境变量读取配置，未设置时使用安全的默认值。
func Load() *Config {
	// 数据文件路径：优先 WOOL_DATA_PATH；兼容旧变量名 WOOL_DB_PATH。
	dataPath := getEnv("WOOL_DATA_PATH", getEnv("WOOL_DB_PATH", "wol.json"))
	// 用户名与监听地址去除首尾空白；用户名全为空白时回退默认值，避免创建无法登录的账号。
	defaultAdmin := strings.TrimSpace(getEnv("WOOL_DEFAULT_ADMIN", "admin"))
	if defaultAdmin == "" {
		defaultAdmin = "admin"
	}
	return &Config{
		DBPath:          dataPath,
		ListenAddr:      strings.TrimSpace(getEnv("WOOL_LISTEN_ADDR", "")),
		JWTSecret:       getEnv("WOOL_JWT_SECRET", ""),
		DefaultAdmin:    defaultAdmin,
		DefaultPassword: getEnv("WOOL_DEFAULT_PASSWORD", "admin123"),
		TrustedProxies:  splitEnvList(getEnv("WOOL_TRUSTED_PROXIES", "")),
	}
}
