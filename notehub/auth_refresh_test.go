package notehub

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRefreshAccessToken(t *testing.T) {
	for _, test := range []struct {
		name     string
		status   int
		body     string
		refresh  string
		rejected bool
	}{
		{"rotation", 200, `{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}`, "new-refresh", false},
		{"retained refresh", 200, `{"access_token":"new-access","expires_in":3600}`, "old-refresh", false},
		{"revoked", 400, `{"error":"invalid_grant","error_description":"private-secret"}`, "", true},
		{"outage", 503, `private-secret`, "", false},
		{"outage with oauth error", 503, `{"error":"invalid_grant"}`, "", false},
		{"malformed", 200, `private-secret`, "", false},
		{"empty token", 200, `{"expires_in":3600}`, "", false},
		{"missing lifetime", 200, `{"access_token":"private-secret"}`, "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Error(err)
					return
				}
				if r.Method != "POST" || r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("client_id") != "notehub_cli" || r.Form.Get("refresh_token") != "old-refresh" || len(r.Form) != 3 {
					t.Error("unexpected refresh request")
				}
				if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" {
					t.Error("unexpected headers")
				}
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			defer server.Close()
			token, err := refreshAccessToken(context.Background(), server.Client(), server.URL, "old-refresh")
			if test.refresh == "" {
				if err == nil || token != nil || errors.Is(err, ErrRefreshTokenRejected) != test.rejected {
					t.Fatalf("unexpected result: %v", err)
				}
				if strings.Contains(err.Error(), "private-secret") {
					t.Fatal("leaked credentials in an error")
				}
				return
			}
			if err != nil || token.AccessToken != "new-access" || token.RefreshToken != test.refresh || time.Until(token.ExpiresAt) < 59*time.Minute {
				t.Fatalf("refresh failed: %v", err)
			}
		})
	}
}

func TestRefreshCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := refreshAccessToken(ctx, http.DefaultClient, "https://unused.invalid", "refresh")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation: %v", err)
	}
}

func TestRefreshAndRevocationHosts(t *testing.T) {
	for _, test := range []struct{ hub, issuer string }{
		{"api.notefile.net", "notehub.io"},
		{"notefile.net", "notehub.io"},
		{"api.other.example", "other.example"},
	} {
		t.Run(test.hub, func(t *testing.T) {
			original := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = original })
			calls := 0
			http.DefaultTransport = authTestTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Scheme != "https" || req.URL.Host != test.issuer {
					t.Error("wrong OAuth issuer")
				}
				if err := req.ParseForm(); err != nil {
					t.Fatal(err)
				}
				if req.Form.Get("client_id") != "notehub_cli" {
					t.Error("wrong OAuth client")
				}
				body := ""
				switch calls {
				case 1:
					if req.URL.Path != "/oauth2/token" || req.Form.Get("refresh_token") != "refresh" {
						t.Error("wrong refresh request")
					}
					body = `{"access_token":"access","refresh_token":"rotated","expires_in":3600}`
				case 2, 3:
					kind, token := "access_token", "access"
					if calls == 3 {
						kind, token = "refresh_token", "rotated"
					}
					if req.URL.Path != "/oauth2/revoke" || req.Form.Get("token_type_hint") != kind || req.Form.Get("token") != token {
						t.Error("wrong revocation request")
					}
				default:
					t.Error("unexpected extra OAuth request")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
			})
			if _, err := RefreshAccessToken(context.Background(), test.hub, "refresh"); err != nil {
				t.Fatal(err)
			}
			if err := RevokeAccessToken(test.hub, "access"); err != nil {
				t.Fatal(err)
			}
			if err := RevokeRefreshToken(test.hub, "rotated"); err != nil {
				t.Fatal(err)
			}
			if calls != 3 {
				t.Fatalf("got %d OAuth requests", calls)
			}
		})
	}
}
