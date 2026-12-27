package auth

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestGenerateAndParseToken(t *testing.T) {
	secret := "test-secret"
	tok, err := GenerateToken(secret, 7, "alice", 3)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := ParseToken(secret, tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.AdminID != 7 || claims.Username != "alice" || claims.TokenVersion != 3 {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if _, err := ParseToken("wrong-secret", tok); err == nil {
		t.Fatal("expected signature failure")
	}
}

func TestParseTokenRejectsWrongIssuerAndMethod(t *testing.T) {
	secret := "test-secret"
	now := time.Now()
	otherIssuer := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
		AdminID: 1, TokenVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "another-app",
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	})
	s, err := otherIssuer.SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseToken(secret, s); err == nil {
		t.Fatal("expected issuer rejection")
	}

	hs384 := jwt.NewWithClaims(jwt.SigningMethodHS384, Claims{
		AdminID: 1, TokenVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	})
	s, _ = hs384.SignedString([]byte(secret))
	if _, err := ParseToken(secret, s); err == nil {
		t.Fatal("expected method rejection")
	}
}

func TestParseTokenRequiresExpiration(t *testing.T) {
	secret := "test-secret"
	now := time.Now()
	noExp := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
		AdminID: 1, TokenVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:   issuer,
			IssuedAt: jwt.NewNumericDate(now),
		},
	})
	s, err := noExp.SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseToken(secret, s); err == nil {
		t.Fatal("expected token without exp to be rejected")
	}
}
