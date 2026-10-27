package notehub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrRefreshTokenRejected means the grant has expired or been revoked and the user
// must authorize a new login. Transport failures do not imply this.
var ErrRefreshTokenRejected = errors.New("refresh token rejected; sign in again")

// RefreshAccessToken silently renews the CLI's OAuth grant. Email is left empty:
// the caller retains the identity from login. No additional request is made after
// rotation, so a failed identity lookup cannot lose the newly issued refresh token.
func RefreshAccessToken(ctx context.Context, hub, refreshToken string) (*AccessToken, error) {
	apiHost, uiHost := loginHosts(hub)
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	token, err := refreshAccessToken(ctx, client, "https://"+uiHost+"/oauth2/token", refreshToken)
	if token != nil {
		token.Host = apiHost
	}
	return token, err
}

func refreshAccessToken(ctx context.Context, client *http.Client, endpoint, refreshToken string) (*AccessToken, error) {
	if refreshToken == "" {
		return nil, ErrRefreshTokenRejected
	}
	form := url.Values{
		"client_id": {"notehub_cli"}, "grant_type": {"refresh_token"}, "refresh_token": {refreshToken},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("token refresh: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rsp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token refresh: %w", err)
	}
	defer rsp.Body.Close()
	var result struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Error        string `json:"error"`
	}
	err = json.NewDecoder(io.LimitReader(rsp.Body, 16384)).Decode(&result)
	if result.Error == "invalid_grant" && (rsp.StatusCode == http.StatusBadRequest || rsp.StatusCode == http.StatusUnauthorized) {
		return nil, ErrRefreshTokenRejected
	}
	// Never include the response body or error_description: it may contain credentials.
	if rsp.StatusCode != http.StatusOK || result.Error != "" {
		return nil, fmt.Errorf("token refresh failed (HTTP %d)", rsp.StatusCode)
	}
	if err != nil || result.AccessToken == "" || result.ExpiresIn <= 0 || result.ExpiresIn > int64((1<<63-1)/time.Second) {
		return nil, errors.New("token refresh returned an invalid token response")
	}
	if result.RefreshToken == "" {
		result.RefreshToken = refreshToken
	}
	return &AccessToken{
		AccessToken: result.AccessToken, RefreshToken: result.RefreshToken,
		ExpiresAt: time.Now().Add(time.Duration(result.ExpiresIn) * time.Second),
	}, nil
}
