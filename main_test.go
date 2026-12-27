package main

import "testing"

func TestIsAllDigits(t *testing.T) {
	cases := map[string]bool{
		"":      false,
		"0":     true,
		"25352": true,
		"25a52": false,
		" 123":  false,
	}
	for in, want := range cases {
		if got := isAllDigits(in); got != want {
			t.Errorf("isAllDigits(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestBrowseURL(t *testing.T) {
	cases := map[string]string{
		":25352":          "http://localhost:25352/",
		"0.0.0.0:25352":   "http://localhost:25352/",
		"[::]:25352":      "http://localhost:25352/",
		"127.0.0.1:8080":  "http://127.0.0.1:8080/",
		"localhost:25352": "http://localhost:25352/",
	}
	for in, want := range cases {
		if got := browseURL(in); got != want {
			t.Errorf("browseURL(%q) = %q, want %q", in, got, want)
		}
	}
}
