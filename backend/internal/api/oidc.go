package api

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/db"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"golang.org/x/oauth2"
)

// OIDC single sign-on, built as a standard authorization-code flow with
// PKCE, run entirely by the backend (a "confidential client" -- the client
// secret never reaches the browser):
//
//  1. The login page's "Sign in with ..." button is a plain link to
//     GET /api/auth/oidc/login. The backend remembers a random state, nonce
//     and PKCE verifier for this attempt and redirects the browser to the
//     identity provider.
//  2. The user signs in there (password, MFA, whatever the provider asks).
//  3. The provider redirects the browser back to GET /api/auth/oidc/callback
//     with a one-time code. The backend swaps that code for tokens directly
//     with the provider, verifies the ID token's signature, issuer, audience,
//     expiry and nonce, maps the user's groups to a step-ui role, finds or
//     creates the matching account, and starts an ordinary step-ui session
//     -- the very same session cookie a password login produces.
//  4. The browser is redirected to the frontend, which sees a valid session.
//
// OIDC sessions use the same cookie as local accounts, with a much shorter
// server-side deadline for checking group membership again.

const (
	oidcStateCookieName = "step_ui_oidc_state"
	oidcStateCookiePath = "/api/auth/oidc"
	// How long a user has to finish signing in at the provider.
	oidcPendingLifetime     = auth.MaxOIDCCheckInterval
	minOIDCCheckSeconds     = 30
	defaultOIDCCheckSeconds = int(auth.MaxOIDCCheckInterval / time.Second)
	// The login endpoint is reachable without a session (it has to be), so
	// cap how many half-finished sign-ins are remembered at once -- stops a
	// flood of hits from growing this map without bound.
	oidcMaxPending = 1000
)

// Error codes passed back to the login page as ?sso_error=<code>. The
// frontend turns each one into a readable message; details go to the
// backend log, not the browser.
const (
	ssoErrUnavailable     = "sso_unavailable"
	ssoErrAccessDenied    = "access_denied"
	ssoErrState           = "state_mismatch"
	ssoErrExpired         = "state_expired"
	ssoErrFailed          = "sso_failed"
	ssoErrNotAuthorized   = "not_authorized"
	ssoErrGroupsMissing   = "groups_missing"
	ssoErrGroupsInvalid   = "groups_invalid"
	ssoErrRefreshMissing  = "refresh_required"
	ssoErrUsernameClash   = "username_conflict"
	ssoErrServer          = "server_error"
	ssoErrTooManyAttempts = "too_many_attempts"
)

type pendingOIDCLogin struct {
	nonce    string
	verifier string
	started  time.Time
	expires  time.Time
}

// oidcRuntime is everything that comes from the provider's discovery
// document, plus the HTTP client used to reach the provider. Built once, on
// first use, then reused until the SSO settings change.
type oidcRuntime struct {
	provider *oidc.Provider
	oauth2   oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
}

// OIDCOptions is a resolved, ready-to-use SSO configuration (secret
// decrypted). It comes from the settings store -- see SSOManager.
type OIDCOptions struct {
	CheckInterval time.Duration
	ProviderName  string
	IssuerURL     string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	AdminGroup    string
	ViewerGroup   string
	GroupsClaim   string
	UsernameClaim string
	Scopes        []string
	TrustCARoot   bool
	ExtraCAPEM    string
}

type OIDCAuth struct {
	lifetime      context.Context
	opts          OIDCOptions
	trust         *catrust.Fetcher
	frontendURL   string
	secureCookies bool

	mu      sync.Mutex
	runtime *oidcRuntime

	pendingMu sync.Mutex
	pending   map[string]pendingOIDCLogin
}

// NewOIDCAuth prepares SSO but doesn't contact the provider yet -- see
// ensureRuntime. frontendURL is where the browser is sent once signed in
// (and back to /login on any failure).
func NewOIDCAuth(opts OIDCOptions, frontendURL string, trust *catrust.Fetcher) *OIDCAuth {
	if opts.CheckInterval == 0 {
		opts.CheckInterval = auth.MaxOIDCCheckInterval
	}
	if opts.GroupsClaim == "" {
		opts.GroupsClaim = "groups"
	}
	if opts.UsernameClaim == "" {
		opts.UsernameClaim = "preferred_username"
	}
	if len(opts.Scopes) == 0 {
		opts.Scopes = []string{"openid", "profile", "email"}
	}
	return &OIDCAuth{
		lifetime:      context.Background(),
		opts:          opts,
		trust:         trust,
		frontendURL:   strings.TrimRight(frontendURL, "/"),
		secureCookies: strings.HasPrefix(strings.ToLower(opts.RedirectURL), "https://"),
		pending:       make(map[string]pendingOIDCLogin),
	}
}

// ensureRuntime fetches the provider's discovery document the first time
// it's needed, and caches it only on success. Deliberately lazy: if the
// identity provider happens to be down when step-ui starts, the backend
// still starts (local login keeps working) and SSO simply starts working
// at the first sign-in attempt after the provider is back.
func (o *OIDCAuth) ensureRuntime(ctx context.Context) (*oidcRuntime, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.runtime != nil {
		return o.runtime, nil
	}

	// Trust: the container's CA store, plus step-ca's root (verified by
	// fingerprint) and/or pasted certificates, if configured. Built here
	// rather than up front so a CA that was unreachable at startup gets
	// retried at the next sign-in.
	pool, warn := o.trust.Pool(ctx, o.opts.TrustCARoot, o.opts.ExtraCAPEM)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	client := &http.Client{Transport: providerTransport{transport}, Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Deliberately NOT the request's own context: go-oidc keeps this
	// context for fetching the provider's signing keys later, so it must
	// outlive the request that happened to trigger discovery. The HTTP
	// client's 12-second timeout bounds the discovery request itself.
	discoveryCtx := oidc.ClientContext(o.lifetime, client)
	provider, err := oidc.NewProvider(discoveryCtx, o.opts.IssuerURL)
	if err != nil {
		if warn != nil {
			return nil, fmt.Errorf("%w (also: couldn't get step-ca's root: %v)", err, warn)
		}
		return nil, err
	}

	scopes := o.opts.Scopes
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}

	// Do not probe a second authentication style on a failed exchange.
	// Retrying a single-use refresh token can invalidate its replacement.
	endpoint := provider.Endpoint()
	var metadata struct {
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, errors.New("invalid provider metadata")
	}
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if !slices.Contains(metadata.Methods, "client_secret_basic") && slices.Contains(metadata.Methods, "client_secret_post") {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	if !validURL(endpoint.TokenURL) || (provider.UserInfoEndpoint() != "" && !validURL(provider.UserInfoEndpoint())) {
		return nil, errors.New("token and UserInfo endpoints must use HTTPS or HTTP loopback")
	}
	o.runtime = &oidcRuntime{
		provider: provider,
		oauth2: oauth2.Config{
			ClientID:     o.opts.ClientID,
			ClientSecret: o.opts.ClientSecret,
			RedirectURL:  o.opts.RedirectURL,
			Endpoint:     endpoint,
			Scopes:       scopes,
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: o.opts.ClientID}),
		client:   client,
	}
	return o.runtime, nil
}

// Probe tries discovery once at startup, purely to put a clear success or
// failure line in the backend log for troubleshooting.
func (o *OIDCAuth) Probe(ctx context.Context) {
	if _, err := o.ensureRuntime(ctx); err != nil {
		log.Print("WARNING: OIDC discovery failed. SSO will retry on demand.")
		return
	}
	log.Printf("OIDC provider discovered at %s", o.opts.IssuerURL)
}

func (o *OIDCAuth) storePending(state string, p pendingOIDCLogin) bool {
	o.pendingMu.Lock()
	defer o.pendingMu.Unlock()
	now := time.Now()
	for k, v := range o.pending {
		if now.After(v.expires) {
			delete(o.pending, k)
		}
	}
	if len(o.pending) >= oidcMaxPending {
		return false
	}
	o.pending[state] = p
	return true
}

// takePending returns and forgets the pending sign-in for state, so each
// state value can be used exactly once.
func (o *OIDCAuth) takePending(state string) (pendingOIDCLogin, bool) {
	o.pendingMu.Lock()
	defer o.pendingMu.Unlock()
	p, ok := o.pending[state]
	delete(o.pending, state)
	if !ok || time.Now().After(p.expires) {
		return pendingOIDCLogin{}, false
	}
	return p, true
}

// roleFor maps the user's groups to a step-ui role. Admin wins if the user
// is in both groups. No match means no access -- the identity provider
// letting someone through is not, by itself, enough.
func (o *OIDCAuth) roleFor(groups []string) db.Role {
	if o.opts.AdminGroup != "" && slices.Contains(groups, o.opts.AdminGroup) {
		return db.RoleAdmin
	}
	if o.opts.ViewerGroup != "" && slices.Contains(groups, o.opts.ViewerGroup) {
		return db.RoleViewer
	}
	return db.RoleNone
}

func (rt *oidcRuntime) userInfo(ctx context.Context, token *oauth2.Token) func() (map[string]any, error) {
	if rt.provider.UserInfoEndpoint() == "" {
		return nil
	}
	return func() (map[string]any, error) {
		info, err := rt.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			return nil, err
		}
		var data map[string]any
		err = info.Claims(&data)
		return data, err
	}
}

// An explicit empty list is authoritative. A partial, null or missing
// claim cannot confirm either membership or its loss.
func (o *OIDCAuth) loginGroups(claims map[string]any, subject string, userInfo func() (map[string]any, error)) ([]string, string) {
	value, present := claims[o.opts.GroupsClaim]
	// UserInfo, when offered, is authoritative even when it omits the
	// group claim. An ID token can still contain an older membership.
	if userInfo != nil {
		info, err := userInfo()
		if err != nil {
			if unavailable(err) {
				return nil, ssoErrUnavailable
			}
			return nil, ssoErrFailed
		}
		if iss, ok := info["iss"]; ok && iss != o.opts.IssuerURL {
			return nil, ssoErrFailed
		}
		if info["sub"] != subject {
			return nil, ssoErrFailed
		}
		value, present = info[o.opts.GroupsClaim]
		for k, v := range info {
			if _, exists := claims[k]; claims != nil && !exists {
				claims[k] = v
			}
		}
	}
	if !present {
		return nil, ssoErrGroupsMissing
	}
	if single, ok := value.(string); ok {
		value = []any{single}
	}
	items, ok := value.([]any)
	if !ok {
		return nil, ssoErrGroupsInvalid
	}
	groups := make([]string, 0, len(items))
	for _, item := range items {
		group, ok := item.(string)
		if !ok || strings.TrimSpace(group) == "" {
			return nil, ssoErrGroupsInvalid
		}
		groups = append(groups, group)
	}
	return groups, ""
}

func stringClaim(claims map[string]any, name string) string {
	if s, ok := claims[name].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func (o *OIDCAuth) usernameFrom(claims map[string]any, subject string) string {
	for _, name := range []string{o.opts.UsernameClaim, "preferred_username", "email"} {
		if v := stringClaim(claims, name); v != "" {
			return v
		}
	}
	return subject
}

func (o *OIDCAuth) loginPageWithError(code string) string {
	return o.frontendURL + "/login?sso_error=" + url.QueryEscape(code)
}

// --- Handlers ---

// AuthConfig tells the login page which sign-in options to show. Needs no
// session (the login page calls it before anyone is signed in) and reveals
// nothing beyond whether SSO is on and the button label.
func (h *Handlers) AuthConfig(c *gin.Context) {
	resp := gin.H{"oidc_enabled": false, "oidc_provider_name": ""}
	if o := h.ssoAuth(); o != nil {
		resp["oidc_enabled"] = true
		resp["oidc_provider_name"] = o.opts.ProviderName
	}
	c.JSON(http.StatusOK, resp)
}

func setOIDCStateCookie(c *gin.Context, o *OIDCAuth, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    value,
		Path:     oidcStateCookiePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   o.secureCookies,
		// Lax still sends the cookie on the provider's top-level redirect
		// back to the callback, which is the only place it's needed.
		SameSite: http.SameSiteLaxMode,
	})
}

// OIDCLogin starts a sign-in: remember state/nonce/PKCE verifier, bind the
// state to this browser with a short-lived cookie, and send the browser to
// the identity provider.
func (h *Handlers) OIDCLogin(c *gin.Context) {
	o := h.ssoAuth()
	if o == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSO is not configured"})
		return
	}

	rt, err := o.ensureRuntime(c.Request.Context())
	if err != nil {
		h.providerError(o, err)
		log.Print("OIDC provider discovery failed")
		c.Redirect(http.StatusFound, o.loginPageWithError(ssoErrUnavailable))
		return
	}

	state, err1 := auth.GenerateSessionToken()
	nonce, err2 := auth.GenerateSessionToken()
	if err1 != nil || err2 != nil {
		c.Redirect(http.StatusFound, o.loginPageWithError(ssoErrServer))
		return
	}
	verifier := oauth2.GenerateVerifier()

	started := time.Now().UTC()
	if !o.storePending(state, pendingOIDCLogin{
		started:  started,
		nonce:    nonce,
		verifier: verifier,
		expires:  started.Add(oidcPendingLifetime),
	}) {
		log.Printf("OIDC: too many sign-ins in progress; refusing a new one")
		c.Redirect(http.StatusFound, o.loginPageWithError(ssoErrTooManyAttempts))
		return
	}

	setOIDCStateCookie(c, o, state, int(oidcPendingLifetime.Seconds()))
	c.Redirect(http.StatusFound, rt.oauth2.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)))
}

// OIDCCallback finishes a sign-in. Every failure lands back on the login
// page with an error code; the reason goes to the backend log.
func (h *Handlers) OIDCCallback(c *gin.Context) {
	o := h.ssoAuth()
	if o == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSO is not configured"})
		return
	}
	fail := func(code string) {
		// Never log token endpoint bodies, raw claims or provider error descriptions.
		log.Printf("OIDC sign-in failed (%s)", code)
		c.Redirect(http.StatusFound, o.loginPageWithError(code))
	}

	// One-shot: clear the state cookie whatever happens next.
	stateCookie, _ := c.Cookie(oidcStateCookieName)
	setOIDCStateCookie(c, o, "", -1)

	if e := c.Query("error"); e != "" {
		code := ssoErrFailed
		if e == "access_denied" {
			code = ssoErrAccessDenied
		}
		fail(code)
		return
	}

	state := c.Query("state")
	if state == "" || stateCookie == "" || subtle.ConstantTimeCompare([]byte(state), []byte(stateCookie)) != 1 {
		fail(ssoErrState)
		return
	}
	pending, ok := o.takePending(state)
	if !ok {
		fail(ssoErrExpired)
		return
	}

	rt, err := o.ensureRuntime(c.Request.Context())
	if err != nil {
		h.providerError(o, err)
		fail(ssoErrUnavailable)
		return
	}

	ctx := oidc.ClientContext(c.Request.Context(), rt.client)
	token, err := rt.oauth2.Exchange(ctx, c.Query("code"), oauth2.VerifierOption(pending.verifier))
	if err != nil {
		h.providerError(o, err)
		if unavailable(err) {
			fail(ssoErrUnavailable)
		} else {
			fail(ssoErrFailed)
		}
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		fail(ssoErrFailed)
		return
	}
	idToken, err := rt.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		fail(ssoErrFailed)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(pending.nonce)) != 1 {
		fail(ssoErrFailed)
		return
	}

	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		fail(ssoErrFailed)
		return
	}

	if azp, ok := claims["azp"]; ok && azp != o.opts.ClientID {
		fail(ssoErrFailed)
		return
	}
	if strings.TrimSpace(idToken.Subject) == "" || idToken.Issuer != o.opts.IssuerURL {
		fail(ssoErrFailed)
		return
	}
	// Start the clock before the redirect. Neither a slow callback nor an
	// older ID token can extend the window. Allow modest IdP clock skew.
	if idToken.IssuedAt.IsZero() || idToken.IssuedAt.After(time.Now().Add(time.Minute)) {
		fail(ssoErrFailed)
		return
	}
	deadline := pending.expires
	if until := idToken.IssuedAt.Add(o.opts.CheckInterval); until.Before(deadline) {
		deadline = until
	}
	if until := time.Now().UTC().Add(o.opts.CheckInterval); until.Before(deadline) {
		deadline = until
	}
	groups, code := o.loginGroups(claims, idToken.Subject, rt.userInfo(ctx, token))
	login := oidcLogin{
		issuer: idToken.Issuer, subject: idToken.Subject, username: o.usernameFrom(claims, idToken.Subject),
		started: pending.started, deadline: deadline, policy: o.policy(),
		refresh: token.RefreshToken, nonce: pending.nonce,
	}
	switch code {
	case "":
		login.role = o.roleFor(groups)
		if login.refresh != "" {
			h.observeSSO(o, true, time.Now().UTC())
		}
	case ssoErrUnavailable:
		h.observeSSO(o, false, time.Now().UTC())
		fail(code)
		return
	case ssoErrGroupsMissing, ssoErrGroupsInvalid:
		login.groupError = code
		// The identity is verified but membership is unknown. End sessions
		// without recording a definitive loss of the last known role.
	default:
		fail(code)
		return
	}
	// A settings reload also invalidates callbacks already exchanging a code.
	h.sso.mu.RLock()
	if h.sso.current != o {
		h.sso.mu.RUnlock()
		fail(ssoErrExpired)
		return
	}
	_, session, err := h.finishOIDCLogin(login)
	h.sso.mu.RUnlock()
	switch {
	case errors.Is(err, errStaleLogin):
		fail(ssoErrExpired)
	case errors.Is(err, errUsernameTaken):
		fail(ssoErrUsernameClash)
	case err != nil:
		fail(ssoErrServer)
	case code != "":
		fail(code)
	case login.role == db.RoleNone:
		fail(ssoErrNotAuthorized)
	case login.refresh == "":
		fail(ssoErrRefreshMissing)
	default:
		h.setSessionCookie(c, session, int(h.db.SessionLifetime.Seconds()))
		c.Redirect(http.StatusFound, o.frontendURL+"/")
	}
}
