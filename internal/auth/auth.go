// Package auth 负责 JWT 令牌的签发与解析。
package auth

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const issuer = "wol-server"

// Claims 是 JWT 中携带的自定义声明。
type Claims struct {
	AdminID      int64  `json:"admin_id"`
	Username     string `json:"username"`
	TokenVersion int64  `json:"token_version"`
	jwt.RegisteredClaims
}

// TokenTTL 是登录令牌的有效期。
const TokenTTL = 24 * time.Hour

// GenerateToken 使用 HS256 算法签发一个管理员令牌。
// tokenVersion 与管理员当前令牌版本绑定，改密/退出登录后可立即使旧令牌失效。
func GenerateToken(secret string, adminID int64, username string, tokenVersion int64) (string, error) {
	now := time.Now()
	claims := Claims{
		AdminID:      adminID,
		Username:     username,
		TokenVersion: tokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(TokenTTL)),
			Issuer:    issuer,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(secret))
}

// ParseToken 校验并解析令牌，返回其中的声明。
func ParseToken(secret, tokenStr string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(secret), nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithIssuer(issuer), jwt.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}
