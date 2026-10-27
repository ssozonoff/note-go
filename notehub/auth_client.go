package notehub

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// OAuthTokenProvider supplies an access token, refreshing it first when needed.
// rejectedToken is empty before a request, or the token a 401 response rejected.
// Return the same token when renewal is unavailable. Implementations own storage
// and synchronization; this lets applications use a keychain or shared storage.
type OAuthTokenProvider func(ctx context.Context, rejectedToken string) (string, error)

// DoAuthenticatedRequest authorizes a request through a token provider. It
// refreshes before sending when needed, and retries a 401 once with a changed
// token if the body is replayable (GetBody is set, or the body is empty).
// The initial 401 notifies the provider even when the request cannot be replayed,
// so subsequent requests can use renewed credentials.
// Only the final response is returned. The caller owns its response body.
// The client's normal timeout and redirect policy applies; credentials are not
// reattached to redirects, so net/http's cross-host protection remains in effect.
func DoAuthenticatedRequest(client *http.Client, req *http.Request, provider OAuthTokenProvider) (*http.Response, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if provider == nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, errors.New("an OAuth token provider is required")
	}
	token, err := provider(req.Context(), "")
	if err != nil || token == "" {
		if req.Body != nil {
			req.Body.Close()
		}
		if err != nil {
			return nil, err
		}
		return nil, errors.New("no access token; sign in first")
	}
	authorized := req.Clone(req.Context())
	if authorized.Header == nil {
		authorized.Header = make(http.Header)
	}
	authorized.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(authorized)
	if err != nil || response.StatusCode != http.StatusUnauthorized {
		return response, err
	}
	renewed, err := provider(req.Context(), token)
	if err != nil {
		response.Body.Close()
		return nil, err
	}
	if renewed == "" || renewed == token || (req.Body != nil && req.Body != http.NoBody && req.GetBody == nil) {
		return response, nil
	}
	response.Body.Close()
	retry := req.Clone(req.Context())
	if retry.Header == nil {
		retry.Header = make(http.Header)
	}
	if req.GetBody != nil {
		retry.Body, err = req.GetBody()
		if err != nil {
			return nil, err
		}
	}
	retry.Header.Set("Authorization", "Bearer "+renewed)
	return client.Do(retry)
}

// OAuthTokenSource renews an OAuth login for applications using note-go. It
// serializes refreshes within this process and keeps rotated tokens in memory.
// Applications sharing credentials across processes should supply their own
// OAuthTokenProvider with storage locking to DoAuthenticatedRequest instead.
type OAuthTokenSource struct {
	once     sync.Once
	mu       chan struct{}
	host     string
	token    AccessToken
	save     func(context.Context, AccessToken) error
	unsaved  bool
	rejected bool
}

// NewOAuthTokenSource starts with a token returned by either login flow. save,
// if non-nil, persists every rotation before requests use it. A failed save is
// retried on the next Token call without exchanging the old refresh token again.
// save runs under the source's lock and must not call back into this source.
func NewOAuthTokenSource(apiHost string, initial AccessToken, save func(context.Context, AccessToken) error) *OAuthTokenSource {
	return &OAuthTokenSource{host: apiHost, token: initial, save: save}
}

// Token implements OAuthTokenProvider. Renewal is silent and never opens a
// browser. Rejected or expired refresh grants return ErrRefreshTokenRejected.
// If early renewal fails, an unexpired token can still be used unless it was
// rejected. Waiting for another caller's renewal respects context cancellation.
func (source *OAuthTokenSource) Token(ctx context.Context, rejectedToken string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// Initialize lazily so even a zero-value source can return its missing-token
	// error. A channel makes waiting for a concurrent refresh cancellable.
	source.once.Do(func() { source.mu = make(chan struct{}, 1) })
	select {
	case source.mu <- struct{}{}:
		defer func() { <-source.mu }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if source.token.AccessToken == "" {
		return "", errors.New("no access token; sign in first")
	}
	if rejectedToken == source.token.AccessToken {
		source.rejected = true
	}
	if source.unsaved {
		if err := source.save(ctx, source.token); err != nil {
			return "", err
		}
		source.unsaved = false
	}
	needsRefresh := !source.token.ExpiresAt.After(time.Now().Add(time.Minute)) || source.rejected
	if source.token.RefreshToken != "" && needsRefresh {
		renewed, err := RefreshAccessToken(ctx, source.host, source.token.RefreshToken)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, ErrRefreshTokenRejected) && !source.rejected && source.token.ExpiresAt.After(time.Now()) {
				return source.token.AccessToken, nil
			}
			return "", err
		}
		source.token.AccessToken = renewed.AccessToken
		source.token.RefreshToken = renewed.RefreshToken
		source.token.ExpiresAt = renewed.ExpiresAt
		source.rejected = false
		if source.save != nil {
			source.unsaved = true
			if err := source.save(ctx, source.token); err != nil {
				return "", err
			}
			source.unsaved = false
		}
	}
	return source.token.AccessToken, nil
}
