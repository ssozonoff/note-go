package notehub

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestPollingLoginUnavailable(t *testing.T) {
	const registrationError = `{"message":"client must register the polling callback, authorization-code flow, and openid email scopes"}`
	for _, tc := range []struct {
		name        string
		status      int
		body        string
		credential  string
		unavailable bool
	}{
		{"unregistered callback", 400, registrationError, "", true},
		{"missing route", 404, "not found", "", true},
		{"unsupported method", 405, "not allowed", "", true},
		{"not implemented", 501, "not implemented", "", true},
		{"bad PKCE", 400, `{"message":"an S256 PKCE challenge is required"}`, "", false},
		{"denied", 401, `{"message":"denied"}`, "", false},
		{"outage", 503, `{"message":"unavailable"}`, "", false},
		{"malformed", 200, "not json", "", false},
		{"already started", 400, registrationError, "poll-secret", false},
		{"lost transaction", 404, "not found", "poll-secret", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: authTestTransport(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			mode := "start"
			if tc.credential != "" {
				mode = "poll"
			}
			_, err := requestPollLogin(context.Background(), client, "https://notehub.example/auth/poll", tc.credential, map[string]any{"mode": mode})
			if err == nil || errors.Is(err, ErrPollingLoginUnavailable) != tc.unavailable {
				t.Errorf("unavailable=%v, error=%v", tc.unavailable, err)
			}
		})
	}
}

// Simulate the provider redirecting the real localhost callback. Scope fallback
// must stay in the same browser, preserve PKCE/state, and only retry once.
func TestBrowserLoginScopeCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name     string
		legacy   bool
		stillBad bool
	}{
		{"refresh enabled", false, false},
		{"legacy registration", true, false},
		{"legacy scopes also refused", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = original })
			exchanges := 0
			http.DefaultTransport = authTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Scheme == "http" {
					return original.RoundTrip(r)
				}
				body := `{"email":"user@example.com"}`
				if r.URL.Path == "/oauth2/token" {
					exchanges++
					body = `{"access_token":"access","expires_in":3600}`
					if !tc.legacy {
						body = `{"access_token":"access","refresh_token":"refresh","expires_in":3600}`
					}
				} else if r.URL.Path != "/userinfo" {
					t.Errorf("unexpected request: %s", r.URL)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			browserCalls := 0
			token, err := initiateBrowserBasedLogin("notehub.example", func(authorize string) error {
				browserCalls++
				u, _ := url.Parse(authorize)
				initial := u.Query()
				if initial.Get("scope") != "openid email offline_access" {
					t.Error("initial authorization did not request refresh")
				}
				client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				callback := func(values url.Values) (int, string, error) {
					resp, err := client.Get(initial.Get("redirect_uri") + "?" + values.Encode())
					if err != nil {
						return 0, "", err
					}
					defer resp.Body.Close()
					_, _ = io.Copy(io.Discard, resp.Body)
					return resp.StatusCode, resp.Header.Get("Location"), nil
				}
				if tc.legacy {
					code, _, err := callback(url.Values{"error": {"invalid_scope"}, "state": {"wrong"}})
					if err != nil || code != http.StatusBadRequest {
						t.Errorf("wrong-state scope error was accepted: %d, %v", code, err)
					}
					code, location, err := callback(url.Values{"error": {"invalid_scope"}, "state": {initial.Get("state")}})
					legacyURL, _ := url.Parse(location)
					if err != nil || code != http.StatusSeeOther || legacyURL.Query().Get("scope") != "openid email" {
						t.Errorf("did not retry legacy scopes: %d, %q, %v", code, location, err)
					}
					for _, key := range []string{"state", "code_challenge", "code_challenge_method", "redirect_uri", "client_id", "signin_name"} {
						if legacyURL.Query().Get(key) != initial.Get(key) {
							t.Errorf("changed %s during scope fallback", key)
						}
					}
				}
				values := url.Values{"code": {"approved"}, "state": {initial.Get("state")}}
				if tc.stillBad {
					values.Del("code")
					values.Set("error", "invalid_scope")
				}
				code, location, err := callback(values)
				result := "success"
				if tc.stillBad {
					result = "failed"
				}
				if err != nil || code != http.StatusSeeOther || location != signInCompleteURL("notehub.example", result) {
					t.Errorf("unexpected final callback: %d, %q, %v", code, location, err)
				}
				return err
			}, BrowserLoginOptions{SignInName: "My CLI"})
			if tc.stillBad {
				if err == nil || !strings.Contains(err.Error(), "invalid_scope") || token != nil || exchanges != 0 {
					t.Fatalf("repeated scope rejection did not stop: token=%v, exchanges=%d, err=%v", token, exchanges, err)
				}
			} else if err != nil || token == nil || token.AccessToken != "access" || (token.RefreshToken != "") != !tc.legacy || exchanges != 1 {
				t.Fatalf("login failed: token=%v, exchanges=%d, err=%v", token, exchanges, err)
			}
			if browserCalls != 1 {
				t.Errorf("opened %d browsers, want one", browserCalls)
			}
		})
	}
}
