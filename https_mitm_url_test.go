package goproxy

import (
	"net/http"
	"net/url"
	"testing"
)

func TestMitmRequestURL(t *testing.T) {
	parse := func(target string) *http.Request {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			t.Fatalf("bad test target %q: %v", target, err)
		}
		return &http.Request{URL: u}
	}

	valid := []struct{ name, host, target, want string }{
		{"origin-form", "example.com:443", "/a/b?x=1&y=%2F", "https://example.com:443/a/b?x=1&y=%2F"},
		{"origin-form keeps escaped path", "example.com:443", "/a%2Fb", "https://example.com:443/a%2Fb"},
		{"origin-form double slash", "example.com:443", "//evil.com/x", "https://example.com:443//evil.com/x"},
		{"absolute-form https", "example.com:443", "https://example.com/p?q=1", "https://example.com/p?q=1"},
	}
	for _, tc := range valid {
		got, err := mitmRequestURL(tc.host, parse(tc.target))
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
			continue
		}
		if got.String() != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got.String(), tc.want)
		}
	}

	invalid := []struct{ name, host, target string }{
		{"http absolute-form", "example.com:443", "http://example.com/"},
		{"asterisk-form", "example.com:443", "*"},
		{"authority in CONNECT target", "user@evil.com:443", "/"},
		{"path in CONNECT target", "example.com:443/x", "/"},
		{"empty CONNECT target", "", "/"},
	}
	for _, tc := range invalid {
		if got, err := mitmRequestURL(tc.host, parse(tc.target)); err == nil {
			t.Errorf("%s: expected error, got %q", tc.name, got)
		}
	}

	if _, err := mitmRequestURL("example.com:443", &http.Request{}); err == nil {
		t.Error("nil URL: expected error")
	}
}
