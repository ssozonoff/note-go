package notehub

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuthenticatedRequest(t *testing.T) {
	for _, tc := range []struct {
		name         string
		firstStatus  int
		lastStatus   int
		noRefresh    bool
		preflightErr bool
		refreshErr   bool
		streamBody   bool
		wantRequests int
		wantErr      bool
	}{
		{"success", 200, 200, false, false, false, false, 1, false},
		{"renewed", 401, 200, false, false, false, false, 2, false},
		{"revoked session", 401, 401, false, false, false, false, 2, false},
		{"no refresh token", 401, 200, true, false, false, false, 1, false},
		{"preflight failure", 200, 200, false, true, false, false, 0, true},
		{"refresh failure", 401, 200, false, false, true, false, 1, true},
		{"forbidden", 403, 200, false, false, false, false, 1, false},
		{"outage", 503, 200, false, false, false, false, 1, false},
		{"nonreplayable body", 401, 200, false, false, false, true, 1, false},
		{"nonreplayable refresh failure", 401, 200, false, false, true, true, 1, true},
		{"nonreplayable legacy token", 401, 200, true, false, false, true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body io.Reader = strings.NewReader(`{"label":"unchanged"}`)
			if tc.streamBody {
				body = io.NopCloser(body)
			}
			req, _ := http.NewRequest(http.MethodPost, "https://api.notehub.example/v1/things", body)
			req.Header.Set("X-Custom", "retained")
			requests, preflight, renewals := 0, 0, 0
			client := &http.Client{Transport: authTestTransport(func(r *http.Request) (*http.Response, error) {
				requests++
				defer r.Body.Close()
				payload, _ := io.ReadAll(r.Body)
				wantToken, status := "access", tc.firstStatus
				if requests == 2 {
					wantToken, status = "renewed", tc.lastStatus
				}
				if r.Header.Get("Authorization") != "Bearer "+wantToken || r.Header.Get("X-Custom") != "retained" || r.Method != "POST" || string(payload) != `{"label":"unchanged"}` {
					t.Error("request credentials, headers, method or body were not preserved")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("response"))}, nil
			})}
			response, err := DoAuthenticatedRequest(client, req, func(ctx context.Context, rejected string) (string, error) {
				if rejected == "" {
					preflight++
					if tc.preflightErr {
						return "", errors.New("cannot renew")
					}
					return "access", nil
				}
				renewals++
				if rejected != "access" {
					t.Error("wrong rejected token")
				}
				if tc.refreshErr {
					return "", ErrRefreshTokenRejected
				}
				if tc.noRefresh {
					return "access", nil
				}
				return "renewed", nil
			})
			if response != nil {
				response.Body.Close()
				wantStatus := tc.firstStatus
				if requests == 2 {
					wantStatus = tc.lastStatus
				}
				if response.StatusCode != wantStatus {
					t.Errorf("response status=%d, want %d", response.StatusCode, wantStatus)
				}
			}
			if (err != nil) != tc.wantErr || requests != tc.wantRequests || preflight != 1 || (renewals == 1) != (tc.firstStatus == 401) {
				t.Errorf("requests=%d preflight=%d renewals=%d err=%v", requests, preflight, renewals, err)
			}
			if req.Header.Get("Authorization") != "" {
				t.Error("mutated caller's headers")
			}
		})
	}
}

func TestOAuthTokenSourceEarlyRefreshFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		lifetime  time.Duration
		rejected  string
		status    int
		body      string
		network   bool
		cancel    bool
		wantToken bool
	}{
		{"network while valid", 30 * time.Second, "", 0, "", true, false, true},
		{"outage while valid", 30 * time.Second, "", 503, "unavailable", false, false, true},
		{"malformed while valid", 30 * time.Second, "", 200, "invalid JSON", false, false, true},
		{"another token rejected", 30 * time.Second, "older-access", 503, "unavailable", false, false, true},
		{"expired", -time.Second, "", 503, "unavailable", false, false, false},
		{"access rejected", 30 * time.Second, "access", 503, "unavailable", false, false, false},
		{"grant rejected", 30 * time.Second, "", 400, `{"error":"invalid_grant"}`, false, false, false},
		{"cancelled during refresh", 30 * time.Second, "", 0, "", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = original })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			http.DefaultTransport = authTestTransport(func(r *http.Request) (*http.Response, error) {
				if tc.cancel {
					cancel()
					return nil, ctx.Err()
				}
				if tc.network {
					return nil, errors.New("connection reset")
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			source := NewOAuthTokenSource("api.notefile.net", AccessToken{
				AccessToken: "access", RefreshToken: "refresh", ExpiresAt: time.Now().Add(tc.lifetime),
			}, nil)
			token, err := source.Token(ctx, tc.rejected)
			if tc.wantToken {
				if token != "access" || err != nil {
					t.Fatalf("did not retain valid access token: token=%q err=%v", token, err)
				}
			} else if token != "" || err == nil {
				t.Fatalf("ignored renewal failure: token=%q err=%v", token, err)
			}
			if tc.cancel && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost cancellation: %v", err)
			}
			if tc.status == 400 && !errors.Is(err, ErrRefreshTokenRejected) {
				t.Fatalf("lost grant rejection: %v", err)
			}
			// A subsequent request must not fall back to an access token already
			// rejected, even if the forced renewal failed and local expiry is later.
			if tc.rejected == "access" {
				if token, err := source.Token(ctx, ""); token != "" || err == nil {
					t.Fatalf("forgot rejected token: token=%q err=%v", token, err)
				}
			}
		})
	}
}

func TestAuthenticatedStreamRenewsForNextRequest(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	refreshes, requests := 0, 0
	http.DefaultTransport = authTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/oauth2/token" {
			refreshes++
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"renewed","refresh_token":"rotated","expires_in":3600}`))}, nil
		}
		requests++
		defer r.Body.Close()
		status, wantToken := 401, "access"
		if requests == 2 {
			status, wantToken = 200, "renewed"
		}
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			t.Error("request used the wrong token")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("response"))}, nil
	})
	source := NewOAuthTokenSource("api.notefile.net", AccessToken{
		AccessToken: "access", RefreshToken: "refresh", ExpiresAt: time.Now().Add(12 * time.Hour),
	}, nil)
	for i, wantStatus := range []int{401, 200} {
		req, _ := http.NewRequest("POST", "https://api.notefile.net/upload", io.NopCloser(strings.NewReader("stream")))
		response, err := DoAuthenticatedRequest(http.DefaultClient, req, source.Token)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != "response" || response.StatusCode != wantStatus || requests != i+1 || refreshes != 1 {
			t.Fatalf("status=%d requests=%d refreshes=%d body=%q err=%v", response.StatusCode, requests, refreshes, body, err)
		}
	}
}

func TestOAuthTokenSourceWaitingCancellation(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	started, release := make(chan struct{}), make(chan struct{})
	http.DefaultTransport = authTestTransport(func(r *http.Request) (*http.Response, error) {
		close(started)
		<-release
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"renewed","refresh_token":"rotated","expires_in":3600}`))}, nil
	})
	source := NewOAuthTokenSource("api.notefile.net", AccessToken{
		AccessToken: "access", RefreshToken: "refresh", ExpiresAt: time.Now().Add(-time.Hour),
	}, nil)
	finished := make(chan error, 1)
	go func() { _, err := source.Token(context.Background(), ""); finished <- err }()
	defer func() {
		close(release)
		if err := <-finished; err != nil {
			t.Errorf("original refresh failed: %v", err)
		}
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	waiter := make(chan error, 1)
	go func() { _, err := source.Token(ctx, ""); waiter <- err }()
	select {
	case err := <-waiter:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected cancellation while waiting: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled caller waited for the unrelated refresh to finish")
	}
}

func TestAuthenticatedRequestRedirect(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: authTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.notehub.example" {
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://unrelated.example/landing"}}, Body: http.NoBody}, nil
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("credentials leaked to redirect host")
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})}
	req, _ := http.NewRequest("GET", "https://api.notehub.example/start", nil)
	response, err := DoAuthenticatedRequest(client, req, func(context.Context, string) (string, error) { calls++; return "access", nil })
	if err != nil || calls != 1 {
		t.Fatalf("redirect failed: %v, provider calls=%d", err, calls)
	}
	response.Body.Close()
}

func TestOAuthTokenSource(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	refreshes, saves := 0, 0
	http.DefaultTransport = authTestTransport(func(r *http.Request) (*http.Response, error) {
		refreshes++
		if r.URL.String() != "https://notehub.io/oauth2/token" {
			t.Errorf("wrong issuer: %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"new-access","refresh_token":"rotated","expires_in":3600}`))}, nil
	})
	initial := AccessToken{Host: "api.notefile.net", Email: "person@example.com", AccessToken: "old-access", RefreshToken: "refresh", ExpiresAt: time.Now().Add(-time.Hour)}
	failSave := errors.New("storage unavailable")
	source := NewOAuthTokenSource(initial.Host, initial, func(ctx context.Context, token AccessToken) error {
		saves++
		if token.Host != initial.Host || token.Email != initial.Email || token.RefreshToken != "rotated" || token.AccessToken != "new-access" {
			t.Error("rotation lost token identity or refresh credentials")
		}
		if saves == 1 {
			return failSave
		}
		return nil
	})
	if _, err := source.Token(context.Background(), ""); !errors.Is(err, failSave) {
		t.Fatalf("save error was lost: %v", err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token, err := source.Token(context.Background(), "old-access")
			if token != "new-access" || err != nil {
				t.Errorf("concurrent renewal: %q, %v", token, err)
			}
		}()
	}
	wg.Wait()
	if refreshes != 1 || saves != 2 {
		t.Errorf("refreshes=%d saves=%d; must reuse rotation after failed save", refreshes, saves)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Token(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Errorf("ignored cancellation: %v", err)
	}
	// Explicit rejection forces renewal even while the access token is fresh.
	http.DefaultTransport = authTestTransport(func(r *http.Request) (*http.Response, error) {
		refreshes++
		return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`))}, nil
	})
	if _, err := source.Token(context.Background(), "new-access"); !errors.Is(err, ErrRefreshTokenRejected) {
		t.Errorf("lost refresh rejection: %v", err)
	}
	legacy := NewOAuthTokenSource(initial.Host, AccessToken{AccessToken: "legacy"}, nil)
	if token, err := legacy.Token(context.Background(), "legacy"); err != nil || token != "legacy" || refreshes != 2 {
		t.Errorf("attempted to renew a legacy login: token=%q refreshes=%d err=%v", token, refreshes, err)
	}
}
