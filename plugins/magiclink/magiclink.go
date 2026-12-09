// Package magiclink implements passwordless sign-in via emailed links,
// mirroring better-auth's magic-link plugin.
package magiclink

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	godevauth "github.com/go-dev-auth/go-dev-auth"
	"github.com/go-dev-auth/go-dev-auth/crypto"
	"github.com/go-dev-auth/go-dev-auth/ratelimit"
	"github.com/go-dev-auth/go-dev-auth/storage"
)

// Options configures the magic link plugin.
type Options struct {
	// SendMagicLink delivers the magic link email. Required.
	SendMagicLink func(ctx context.Context, email, url, token string) error
	// ExpiresIn defaults to 5 minutes.
	ExpiresIn time.Duration
	// DisableSignUp rejects e-mails without an existing account.
	DisableSignUp bool
}

// tokenKind namespaces magic-link tokens in the verification table.
const tokenKind = "magic-link"

// errUnverifiedAccountExists refuses a link for an address that already
// belongs to an account nobody has proven they own.
var errUnverifiedAccountExists = godevauth.NewAPIError(http.StatusUnauthorized,
	"UNVERIFIED_ACCOUNT_EXISTS",
	"An account with this email already exists but its email was never verified. Sign in with your original method.")

// withErrorCode marks a redirect target with the failure, so the page
// the user lands on can say why instead of showing a bare form.
func withErrorCode(to, code string) string {
	u, err := url.Parse(to)
	if err != nil {
		return to
	}
	q := u.Query()
	q.Set("error", code)
	u.RawQuery = q.Encode()
	return u.String()
}

// Plugin implements the magic link plugin.
type Plugin struct {
	opts Options
	auth *godevauth.Auth
}

// New builds the plugin.
//
// Options.SendMagicLink is required; it is validated in Init rather
// than by making the argument mandatory, so every plugin in this
// repository has the same constructor shape.
func New(opts ...Options) *Plugin {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.ExpiresIn == 0 {
		o.ExpiresIn = 5 * time.Minute
	}
	return &Plugin{opts: o}
}

// ID implements godevauth.Plugin.
func (p *Plugin) ID() string { return "magic-link" }

// Init implements godevauth.Plugin.
func (p *Plugin) Init(a *godevauth.Auth) error {
	if p.opts.SendMagicLink == nil {
		return errors.New("magiclink: Options.SendMagicLink is required")
	}
	p.auth = a
	return nil
}

// Routes implements godevauth.Plugin.
func (p *Plugin) Routes() []godevauth.Route {
	// M9: both endpoints are attacker-facing oracles — one sends email
	// on demand, the other consumes guessable tokens — so they carry
	// the same strict limit as /sign-in/email rather than the global
	// default (which allowed ~600 emails/minute/IP).
	strict := &ratelimit.Rule{Window: 10 * time.Second, Max: 3}
	return []godevauth.Route{
		{Method: http.MethodPost, Path: "/sign-in/magic-link", Handler: p.handleSignIn, RateLimit: strict},
		{Method: http.MethodGet, Path: "/magic-link/verify", Handler: p.handleVerify, RateLimit: strict},
	}
}

type signInBody struct {
	Email              string `json:"email"`
	Name               string `json:"name"`
	CallbackURL        string `json:"callbackURL"`
	NewUserCallbackURL string `json:"newUserCallbackURL"`
	ErrorCallbackURL   string `json:"errorCallbackURL"`
}

type linkPayload struct {
	Email              string `json:"email"`
	Name               string `json:"name,omitempty"`
	CallbackURL        string `json:"callbackURL,omitempty"`
	NewUserCallbackURL string `json:"newUserCallbackURL,omitempty"`
	ErrorCallbackURL   string `json:"errorCallbackURL,omitempty"`
}

func (p *Plugin) handleSignIn(c *godevauth.Ctx) error {
	var body signInBody
	if err := c.BindJSON(&body); err != nil {
		return err
	}
	// A magic link with sign-up enabled creates the account on first use,
	// so a malformed address here becomes a user who can never receive a
	// link again. Hold it to the same e-mail rule as the sign-up path.
	if err := p.auth.ValidateEmail(body.Email); err != nil {
		return err
	}
	ctx := c.Context()
	if p.opts.DisableSignUp {
		if _, err := p.auth.FindUserByEmail(ctx, body.Email); err != nil {
			// Returning USER_NOT_FOUND here told an attacker which
			// addresses are registered. Answer exactly as the success
			// path does, and do comparable work, so the response neither
			// says nor times the difference. No link is sent.
			p.auth.DummyTokenWrite(ctx)
			return c.JSON(http.StatusOK, map[string]any{"status": true})
		}
	}
	token := crypto.GenerateToken(24)
	payload, err := json.Marshal(linkPayload{
		Email:              body.Email,
		CallbackURL:        body.CallbackURL,
		NewUserCallbackURL: body.NewUserCallbackURL,
		ErrorCallbackURL:   body.ErrorCallbackURL,
	})
	if err != nil {
		return err
	}
	if err := p.auth.StoreTokenValue(ctx, tokenKind, token, string(payload), p.opts.ExpiresIn); err != nil {
		return err
	}
	verifyURL := c.BaseURL() + "/magic-link/verify?token=" + url.QueryEscape(token)
	if body.CallbackURL != "" {
		verifyURL += "&callbackURL=" + url.QueryEscape(body.CallbackURL)
	}
	if err := p.opts.SendMagicLink(ctx, body.Email, verifyURL, token); err != nil {
		p.auth.Logger().Error("magiclink: failed to send", "err", err)
		return godevauth.NewAPIError(http.StatusInternalServerError, "FAILED_TO_SEND_EMAIL", "Failed to send email")
	}
	return c.JSON(http.StatusOK, map[string]any{"status": true})
}

func (p *Plugin) handleVerify(c *godevauth.Ctx) error {
	token := c.Query("token")
	if token == "" {
		return godevauth.ErrInvalidToken
	}
	ctx := c.Context()
	fail := func(payload *linkPayload, apiErr *godevauth.APIError) error {
		if payload != nil && payload.ErrorCallbackURL != "" {
			if to, ok := p.auth.SafeRedirect(payload.ErrorCallbackURL); ok {
				return c.Redirect(withErrorCode(to, apiErr.Code))
			}
		}
		if cb := c.Query("callbackURL"); cb != "" {
			if to, ok := p.auth.SafeRedirect(cb); ok {
				return c.Redirect(withErrorCode(to, apiErr.Code))
			}
		}
		return apiErr
	}
	value, err := p.auth.ConsumeToken(ctx, tokenKind, token)
	if err != nil {
		return fail(nil, godevauth.ErrInvalidToken)
	}
	var payload linkPayload
	if err := json.Unmarshal([]byte(value), &payload); err != nil {
		return fail(nil, godevauth.ErrInvalidToken)
	}

	isNew := false
	user, err := p.auth.FindUserByEmail(ctx, payload.Email)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			return err
		}
		if p.opts.DisableSignUp {
			return fail(&payload, godevauth.ErrInvalidToken)
		}
		user, err = p.auth.CreateUser(ctx, &storage.User{
			// The link is proof of address control, not of the name the
			// requester typed — an attacker could have requested the link
			// for this address. The user sets their name after signing in.
			Name:          "",
			Email:         payload.Email,
			EmailVerified: true,
		})
		if err != nil {
			return err
		}
		isNew = true
		p.auth.EmitEvent(c, godevauth.Event{
			Type: godevauth.EventSignUp, ActorID: user.ID, Email: user.Email, Method: p.ID(),
		})
	} else if !user.EmailVerified {
		// The link proves control of the inbox, not ownership of this
		// account. Anyone can register an address without verifying it
		// (or re-point an unverified account at it via /change-email),
		// leaving behind a password, sessions, passkeys or API keys.
		// Verifying and signing in here would hand the inbox owner an
		// account the attacker still holds keys to, and the attacker
		// would then see everything the victim stores in it. The
		// social path refuses the same case for the same reason.
		return fail(&payload, errUnverifiedAccountExists)
	}

	// Route through SignInUser so sign-in guards (two-factor, bans)
	// apply to magic links exactly as they do to password sign-in, and
	// so the audit trail records the sign-in with its method.
	c.SetAuthMethod(p.ID())
	sess, handled, err := p.auth.SignInUser(c, user, true)
	if err != nil {
		return err
	}
	if handled {
		return nil
	}

	target := payload.CallbackURL
	if isNew && payload.NewUserCallbackURL != "" {
		target = payload.NewUserCallbackURL
	}
	if target != "" {
		if to, ok := p.auth.SafeRedirect(target); ok {
			return c.Redirect(to)
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"token": sess.Token, "user": user})
}
