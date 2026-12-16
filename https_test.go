package goproxy

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"testing"
)

var proxytests = map[string]struct {
	noProxy          string
	envHttpsProxy    string
	customHttpsProxy string
	url              string
	expectProxy      string
}{
	"do not proxy without a proxy configured":   {"", "", "", "https://foo.bar/baz", ""},
	"proxy with a proxy configured":             {"", "daproxy", "", "https://foo.bar/baz", "http://daproxy:http"},
	"proxy without a scheme":                    {"", "daproxy", "", "//foo.bar/baz", "http://daproxy:http"},
	"proxy with a proxy configured with a port": {"", "http://daproxy:123", "", "https://foo.bar/baz", "http://daproxy:123"},
	"proxy with an https proxy configured":      {"", "https://daproxy", "", "https://foo.bar/baz", "https://daproxy:https"},
	"proxy with a non-matching no_proxy":        {"other.bar", "daproxy", "", "https://foo.bar/baz", "http://daproxy:http"},
	"do not proxy with a full no_proxy match":   {"foo.bar", "daproxy", "", "https://foo.bar/baz", ""},
	"do not proxy with a suffix no_proxy match": {".bar", "daproxy", "", "https://foo.bar/baz", ""},
	"proxy with an custom https proxy":          {"", "https://daproxy", "https://customproxy", "https://foo.bar/baz", "https://customproxy:https"},
}

var envKeys = []string{"no_proxy", "http_proxy", "https_proxy", "NO_PROXY", "HTTP_PROXY", "HTTPS_PROXY"}

func TestHttpsProxyAddr(t *testing.T) {
	for _, k := range envKeys {
		v, ok := os.LookupEnv(k)
		if ok {
			defer func() {
				os.Setenv(k, v)
			}()
			os.Unsetenv(k)
		} else {
			defer func() {
				os.Unsetenv(k)
			}()
		}
	}
	os.Setenv("http_proxy", "should.never.use.this")

	for name, spec := range proxytests {
		t.Run(name, func(t *testing.T) {
			os.Setenv("no_proxy", spec.noProxy)
			os.Setenv("https_proxy", spec.envHttpsProxy)

			url, err := url.Parse(spec.url)
			if err != nil {
				t.Fatalf("bad test input URL %s: %v", spec.url, err)
			}

			var customHTTPSProxy *string
			if spec.customHttpsProxy != "" {
				customHTTPSProxy = &spec.customHttpsProxy
			}
			actual, err := httpsProxyAddr(url, customHTTPSProxy, nil)
			if err != nil {
				t.Fatalf("unexpected error parsing proxy from env: %#v", err)
			}
			if actual != spec.expectProxy {
				t.Errorf("expected proxy url '%s' but got '%s'", spec.expectProxy, actual)
			}

			os.Unsetenv("no_proxy")
			os.Unsetenv("https_proxy")
		})
	}
}

func TestPerInstanceProxyConfig(t *testing.T) {
	for _, key := range envKeys {
		key := key
		if previous, exists := os.LookupEnv(key); exists {
			defer os.Setenv(key, previous)
		} else {
			defer os.Unsetenv(key)
		}
		os.Unsetenv(key)
	}
	const (
		target   = "example.test:443"
		envHTTP  = "http://env-http.example:3128"
		envHTTPS = "http://env-https.example:3128"
		custom   = "http://custom.example:3128"
	)
	os.Setenv("HTTP_PROXY", envHTTP)
	os.Setenv("HTTPS_PROXY", envHTTPS)

	empty, customAddr := "", custom
	tests := []struct {
		name       string
		envNoProxy string
		opts       []ProxyHttpServerOptions
		wantHTTP   string
		wantDial   string
	}{
		{
			name:     "clear HTTP and inherit HTTPS",
			opts:     []ProxyHttpServerOptions{WithHttpProxyAddr(&empty)},
			wantDial: "env-https.example:3128",
		},
		{
			name:     "clear HTTPS and inherit HTTP",
			opts:     []ProxyHttpServerOptions{WithHttpsProxyAddr(&empty)},
			wantHTTP: envHTTP, wantDial: target,
		},
		{
			name:     "override both addresses",
			opts:     []ProxyHttpServerOptions{WithHttpProxyAddr(&customAddr), WithHttpsProxyAddr(&customAddr)},
			wantHTTP: custom, wantDial: "custom.example:3128",
		},
		{
			name:       "replace the inherited bypass list",
			envNoProxy: "unrelated.example",
			opts:       []ProxyHttpServerOptions{WithNoProxy("example.test")},
			wantDial:   target,
		},
		{
			name:       "clear the inherited bypass list",
			envNoProxy: "example.test",
			opts:       []ProxyHttpServerOptions{WithNoProxy("")},
			wantHTTP:   envHTTP, wantDial: "env-https.example:3128",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			os.Setenv("NO_PROXY", tc.envNoProxy)
			proxy := NewProxyHttpServer(tc.opts...)
			plain := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.test"}}
			selected, err := proxy.Tr.Proxy(plain)
			if err != nil {
				t.Fatal(err)
			}
			gotHTTP := ""
			if selected != nil {
				gotHTTP = selected.String()
			}
			if gotHTTP != tc.wantHTTP {
				t.Errorf("HTTP upstream = %q, want %q", gotHTTP, tc.wantHTTP)
			}
			if tc.name == "clear HTTPS and inherit HTTP" {
				plain.URL.Scheme = "https"
				if upstream, err := proxy.Tr.Proxy(plain); upstream != nil || err != nil {
					t.Errorf("HTTPS transport must go direct, got %v, %v", upstream, err)
				}
			}

			stop := errors.New("stop after recording dial")
			for _, action := range []ConnectActionLiteral{ConnectAccept, ConnectHTTPMitm} {
				var dialed string
				proxy.Tr.Dial = func(_, addr string) (net.Conn, error) {
					dialed = addr
					return nil, stop
				}
				req := &http.Request{URL: &url.URL{Host: target}}
				ctx := &ProxyCtx{ConnectAction: action, Req: req, proxy: proxy}
				if _, err := proxy.dialConnectRequest(ctx, req, target); !errors.Is(err, stop) {
					t.Fatalf("CONNECT action %v: expected a dial, got %v", action, err)
				}
				if dialed != tc.wantDial {
					t.Errorf("CONNECT action %v dialed %q, want %q", action, dialed, tc.wantDial)
				}
			}
		})
	}
}
