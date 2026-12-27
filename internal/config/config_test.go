package config

import (
	"reflect"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("WOOL_DATA_PATH", "")
	t.Setenv("WOOL_DB_PATH", "")
	t.Setenv("WOOL_LISTEN_ADDR", "")
	t.Setenv("WOOL_JWT_SECRET", "")
	t.Setenv("WOOL_DEFAULT_ADMIN", "")
	t.Setenv("WOOL_DEFAULT_PASSWORD", "")
	t.Setenv("WOOL_TRUSTED_PROXIES", "")
	cfg := Load()
	if cfg.DBPath != "wol.json" || cfg.ListenAddr != "" || cfg.JWTSecret != "" ||
		cfg.DefaultAdmin != "admin" || cfg.DefaultPassword != "admin123" || len(cfg.TrustedProxies) != 0 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadTrimsDefaultAdminAndListenAddr(t *testing.T) {
	t.Setenv("WOOL_DEFAULT_ADMIN", "  root  ")
	t.Setenv("WOOL_LISTEN_ADDR", " :25353 ")
	cfg := Load()
	if cfg.DefaultAdmin != "root" || cfg.ListenAddr != ":25353" {
		t.Fatalf("values not trimmed: admin=%q listen=%q", cfg.DefaultAdmin, cfg.ListenAddr)
	}
	// 全空白用户名回退默认值，避免创建无法登录的管理员。
	t.Setenv("WOOL_DEFAULT_ADMIN", "   ")
	if cfg := Load(); cfg.DefaultAdmin != "admin" {
		t.Fatalf("blank admin did not fall back to default: %q", cfg.DefaultAdmin)
	}
}

func TestLoadOverrides(t *testing.T) {
	t.Setenv("WOOL_DATA_PATH", "/tmp/wol.json")
	t.Setenv("WOOL_JWT_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("WOOL_TRUSTED_PROXIES", "10.0.0.1, 172.16.0.0/12,, ")
	cfg := Load()
	if cfg.DBPath != "/tmp/wol.json" || cfg.JWTSecret != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("unexpected overrides: %+v", cfg)
	}
	want := []string{"10.0.0.1", "172.16.0.0/12"}
	if !reflect.DeepEqual(cfg.TrustedProxies, want) {
		t.Fatalf("TrustedProxies = %v, want %v", cfg.TrustedProxies, want)
	}
}
