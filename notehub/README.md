# OAuth authentication for Notehub applications

Use the OAuth login functions to obtain an `AccessToken`, then send authenticated
requests through `DoAuthenticatedRequest`. `NewOAuthTokenSource` provides silent
renewal for applications that hold their credentials in one process:

```go
login, err := notehub.InitiateBrowserBasedLogin("api.notefile.net")
if err != nil {
    return err
}
source := notehub.NewOAuthTokenSource("api.notefile.net", *login, nil)
request, err := http.NewRequestWithContext(ctx, http.MethodGet,
    "https://api.notefile.net/v1/projects", nil)
if err != nil {
    return err
}
response, err := notehub.DoAuthenticatedRequest(http.DefaultClient, request, source.Token)
if err != nil {
    return err
}
defer response.Body.Close()
// Read response.Body and check response.StatusCode.
```

The SDK keeps tokens in memory. It does not read or write credential files, access
keychains, or lock storage across processes. Applications own those responsibilities
through the optional persistence callback or token provider described below.

Reuse the source for every operation. It renews access tokens within a minute of
expiration, preserves rotated refresh tokens, and serializes concurrent renewal.
Callers waiting for another renewal can cancel through their request context.
If early renewal fails, the source keeps using its unexpired access token unless
that token or the refresh grant was rejected. Expired tokens and cancellation
still produce errors; persistence failures after rotation are also returned.
A 401 triggers one renewal attempt and one replay if a different token is available.
Other HTTP failures are returned without retry. Requests with bodies can be replayed
only when `Request.GetBody` is available; `http.NewRequest` sets it for `bytes.Buffer`,
`bytes.Reader`, and `strings.Reader`. The caller must still inspect the final HTTP
status. The helper preserves the HTTP client's redirect and timeout behavior.
A 401 from a request that cannot be replayed still notifies the provider so it
can renew credentials for the next request. The original request is sent only once.

For persistent credentials, supply a callback as the final `NewOAuthTokenSource`
argument: `func(context.Context, notehub.AccessToken) error`. Store the entire rotated
token pair and expiry privately and atomically. The callback runs before the new
access token is returned and must not call back into the source. If saving fails,
the source keeps the rotation in memory and retries saving on the next call.

Applications that share credentials across processes can implement an
`OAuthTokenProvider` instead. Its arguments are the request context and the rejected
access token, or an empty string for the initial request. Read current storage under
a process lock, refresh if needed with `RefreshAccessToken`, persist the rotation,
and return the access token. If another process already replaced the rejected token,
reuse the replacement. Returning the same token after a 401 declines a retry.
The Notehub CLI supplies such a provider; SDK code does not read CLI configuration.

Renewal never opens a browser. A rejected refresh grant returns
`ErrRefreshTokenRejected`, allowing the application to request new user approval.
Refresh does not bypass a deleted or suspended Notehub sign-in: renewed tokens
remain bound to that sign-in and API requests are refused after revocation.

The deployment template uses a 12-hour access-token lifetime and a 72-hour
refresh-token lifetime. Each successful renewal starts a new 72-hour refresh
window in the configured Hydra v2.2.0; regular API calls do not extend that
window unless they trigger renewal. After it expires, the user must sign in
again. Notehub also enforces its separate 72-hour sign-in inactivity lifetime.
These are service policies, shared with other clients unless overridden for a
particular client, rather than a lifetime imposed by the SDK. See the
[refresh handler used by Hydra v2.2.0](https://github.com/ory/fosite/blob/ac9ae4bd99d7/handler/oauth2/flow_refresh.go#L88-L93).

These login and renewal functions use the registered public `notehub_cli` OAuth
client. The service must permit `offline_access` and the `refresh_token` grant for
that client to issue refresh tokens. The localhost login flow retries once with
`openid email` if the registration rejects the refresh scope. Login can therefore
succeed without a refresh token, in which case renewal is unavailable.

Polling login remains an outbound-only flow. `ErrPollingLoginUnavailable` identifies
an unavailable start endpoint or a missing callback registration, so interactive
applications may fall back to localhost login. Do not use that fallback for a remote
browser that cannot reach the application's local callback. Denial and failures
after polling begins are not classified as polling unavailability.
