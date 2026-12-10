// Package session keeps a signed-in user signed in: it issues the session token, carries it in a cookie, checks
// it on every request against the store and ends the session at sign-out or when a time limit passes.
//
// # Token and cookie
//
// The token is 256 random bits from crypto/rand, generated anew whenever a session starts or is renewed. The
// store receives only its SHA-256 hash, so a copy of the database does not let anyone take over a session. The
// token reaches the browser only in a Set-Cookie header, in a cookie with the __Host- prefix and the attributes
// Secure, HttpOnly, Path=/ and SameSite=Lax (or Strict), without Domain. The cookie holds nothing but the token.
// The application must be served over HTTPS; a browser does not accept such a cookie over plain HTTP.
//
// # Time limits
//
// A session ends when nothing was done in it for [Config.IdleTimeout] or when [Config.AbsoluteTimeout] has passed
// since the user last authenticated, whichever comes first. Both limits are enforced on the server at every
// request; the cookie is not trusted for them. The defaults, 30 minutes and 12 hours, are within what NIST SP
// 800-63B-4 recommends for AAL2 (1 hour and 24 hours). Document the values the application uses.
//
// By default the cookie has no expiry, so the browser forgets it when it is closed. With [Config.Persistent] the
// cookie is kept until the absolute limit.
//
// # Use
//
// Call [Manager.Start] only after the user has authenticated, [Manager.Load] at every request,
// [Manager.Renew] after a re-authentication and [Manager.End] at sign-out. Every error is an [*Error] with a
// fixed [Code].
package session

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/polestorm/goauthgo/store"
)

// Code is the stable identifier of an error of this package.
type Code string

// The codes of all errors this package returns.
const (
	// CodeNone: the request carries no session: no cookie, a malformed one, or a token the store does not know
	// (ended, replaced, or never issued).
	CodeNone Code = "session-none"
	// CodeExpired: the session passed its inactivity limit or its absolute limit and has been ended.
	CodeExpired Code = "session-expired"
	// CodeInvalid: the configuration or the arguments are not usable.
	CodeInvalid Code = "session-invalid"
	// CodeStore: the store failed; Err holds its error. The request must be treated as not signed in.
	CodeStore Code = "session-store-failure"
	// CodeLimit: the account already has [Config.MaxPerAccount] sessions and [Config.RefuseOverLimit] is set.
	CodeLimit Code = "session-limit"
)

// Error is the error type of this package.
type Error struct {
	// Code is the stable reason.
	Code Code
	// Message is a short English description. It never contains a token.
	Message string
	// Err is the error of the store when Code is CodeStore, otherwise nil.
	Err error
}

// Error returns the message with the code.
func (e *Error) Error() string {
	return "session: " + e.Message + " [" + string(e.Code) + "]"
}

// Unwrap returns the error of the store.
func (e *Error) Unwrap() error { return e.Err }

func fail(code Code, message string) *Error { return &Error{Code: code, Message: message} }

func storeFailure(err error) *Error {
	return &Error{Code: CodeStore, Message: "the session store failed", Err: err}
}

// Defaults of [Config].
const (
	// DefaultCookieName is the name of the session cookie.
	DefaultCookieName = "__Host-session"
	// DefaultIdleTimeout is the inactivity limit.
	DefaultIdleTimeout = 30 * time.Minute
	// DefaultAbsoluteTimeout is the limit counted from the last authentication.
	DefaultAbsoluteTimeout = 12 * time.Hour
	// DefaultTouchInterval is how often activity is written to the store.
	DefaultTouchInterval = time.Minute
)

// Config configures a [Manager]. Only Store is required.
type Config struct {
	// Store keeps the sessions.
	Store store.Sessions
	// CookieName is the name of the cookie. It must start with "__Host-". Empty means [DefaultCookieName].
	CookieName string
	// IdleTimeout ends a session after this time without activity. Zero means [DefaultIdleTimeout].
	IdleTimeout time.Duration
	// AbsoluteTimeout ends a session this long after the last authentication, whatever the activity. Zero means
	// [DefaultAbsoluteTimeout].
	AbsoluteTimeout time.Duration
	// TouchInterval limits how often activity is written to the store: a request within this time of the last
	// recorded activity writes nothing. A session may therefore end up to this much earlier than IdleTimeout
	// after the last request. Zero means [DefaultTouchInterval] or a tenth of IdleTimeout, whichever is smaller;
	// a negative value records every request.
	TouchInterval time.Duration
	// Strict sets SameSite=Strict instead of SameSite=Lax: the browser then sends the cookie only with requests
	// that start on the site itself, so a user following a link from elsewhere arrives signed out.
	Strict bool
	// Persistent makes the browser keep the cookie until the absolute limit instead of forgetting it when it is
	// closed.
	Persistent bool
	// MaxPerAccount limits how many sessions one account may have at a time. Zero means no limit. When an
	// account at the limit signs in again, its session with the oldest authentication is ended, or, with
	// RefuseOverLimit, [Manager.Start] fails with [CodeLimit]. Two sign-ins of one account arriving at the same
	// moment may leave it one session over the limit until the next sign-in.
	MaxPerAccount int
	// RefuseOverLimit makes a sign-in over MaxPerAccount fail instead of ending the oldest session. A user who
	// lost a device then waits for a session to expire, unless an administrator ends the sessions of the account.
	RefuseOverLimit bool
	// Expired, when not nil, is called when a request arrives with a session that has passed a time limit,
	// before the session is removed; limit is "idle" or "absolute". It is for the audit trail. If it returns an
	// error, Load fails with [CodeStore] and the session stays, so that the next request reports it
	// again. Sessions removed by [Manager.Sweep] before their owner comes back are not reported, and two
	// requests arriving at the same moment may report one session twice.
	Expired func(ctx context.Context, s *Session, limit string) error
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// Manager starts, checks and ends sessions. It is safe for concurrent use.
type Manager struct {
	store      store.Sessions
	name       string
	idle       time.Duration
	absolute   time.Duration
	touch      time.Duration
	sameSite   http.SameSite
	persistent bool
	max        int
	refuse     bool
	expired    func(context.Context, *Session, string) error
	now        func() time.Time
}

// New returns a Manager. The error is an [*Error] with [CodeInvalid] when the store is missing, the cookie name
// does not start with "__Host-" or is not a valid cookie name, or a time limit is negative.
func New(c Config) (*Manager, error) {
	if c.Store == nil {
		return nil, fail(CodeInvalid, "the configuration has no store")
	}
	if c.CookieName == "" {
		c.CookieName = DefaultCookieName
	}
	if !strings.HasPrefix(c.CookieName, "__Host-") || !validName(c.CookieName) {
		return nil, fail(CodeInvalid, "the cookie name must be a cookie name that starts with __Host-")
	}
	if c.IdleTimeout < 0 || c.AbsoluteTimeout < 0 || c.MaxPerAccount < 0 {
		return nil, fail(CodeInvalid, "a time limit or the limit of sessions is negative")
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.AbsoluteTimeout == 0 {
		c.AbsoluteTimeout = DefaultAbsoluteTimeout
	}
	if c.TouchInterval == 0 {
		c.TouchInterval = min(DefaultTouchInterval, c.IdleTimeout/10)
	}
	m := &Manager{
		store: c.Store, name: c.CookieName, idle: c.IdleTimeout, absolute: c.AbsoluteTimeout,
		touch: c.TouchInterval, sameSite: http.SameSiteLaxMode, persistent: c.Persistent, expired: c.Expired, now: c.Now,
		max: c.MaxPerAccount, refuse: c.RefuseOverLimit,
	}
	if c.Strict {
		m.sameSite = http.SameSiteStrictMode
	}
	if m.now == nil {
		m.now = time.Now
	}
	return m, nil
}

// validName sprawdza, że nazwa składa się ze znaków dozwolonych w nazwie ciasteczka (token z RFC 6265 pkt 4.1.1).
func validName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`()<>@,;:\"/[]?={}`, c) >= 0 {
			return false
		}
	}
	return true
}

// Session is a session that has been checked against the store.
type Session struct {
	// AccountID is the account that is signed in.
	AccountID string
	// Method names how the user authenticated, as given to [Manager.Start] or [Manager.Renew].
	Method string
	// Address is the client address given to [Manager.Start].
	Address string
	// AuthenticatedAt is when the user last authenticated in this session.
	AuthenticatedAt time.Time
	// LastSeenAt is the last recorded activity.
	LastSeenAt time.Time
	// ExpiresAt is when the session ends if nothing more is done in it.
	ExpiresAt time.Time
	// ID identifies the session in events and in a list of sessions. It is derived from the hash of the token
	// and cannot be used to act in the session.
	ID string
	// CSRFToken is a value bound to this session that the pages of the application put into their forms and
	// that the package csrf checks on requests that change state. It is derived from the session token with
	// HMAC-SHA-256, so it changes whenever the session token does, it does not reveal the session token, and
	// nothing has to be stored for it. Unlike the session token it may appear in the HTML of a page.
	CSRFToken string

	hash store.TokenHash
}

// Start describes the authentication that begins a session.
type Start struct {
	// AccountID is the account that has just authenticated.
	AccountID string
	// Method names what was checked, for example "password" or "password+totp". Never name more than was
	// checked.
	Method string
	// Address is the client address to record with the session; it may be empty.
	Address string
}

const (
	tokenBytes  = 32
	tokenLength = 43 // znaki Base64 URL bez dopełnienia dla 32 bajtów
)

// tokenAlphabet to jedyne znaki tokenu; dekoder biblioteki standardowej pomija CR i LF, więc alfabet sprawdzamy
// sami (to samo znalezisko co przy napisach PHC w etapie 1).
const tokenAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

var tokenEncoding = base64.RawURLEncoding.Strict()

// newToken zwraca token do ciasteczka, jego skrót dla magazynu i token CSRF tej sesji.
func newToken() (token string, hash store.TokenHash, csrf string) {
	raw := make([]byte, tokenBytes)
	rand.Read(raw) // never fails: crypto/rand aborts the program when the system has no randomness
	return tokenEncoding.EncodeToString(raw), sha256.Sum256(raw), csrfToken(raw)
}

// csrfToken wyprowadza z tokenu sesji wartość do formularzy: HMAC-SHA-256 z tokenem jako kluczem i stałą
// etykietą. Kto zna token CSRF (jest w HTML strony), nie odtworzy z niego tokenu sesji.
func csrfToken(raw []byte) string {
	mac := hmac.New(sha256.New, raw)
	mac.Write([]byte("goauthgo csrf token v1"))
	return tokenEncoding.EncodeToString(mac.Sum(nil))
}

// parseToken zwraca skrót tokenu z wartości ciasteczka; ok jest fałszem dla każdej wartości, której Start nie
// mógł wystawić (zła długość, znak spoza alfabetu, niezerowe bity końcowe).
func parseToken(value string) (h store.TokenHash, csrf string, ok bool) {
	if len(value) != tokenLength {
		return h, "", false
	}
	for i := 0; i < len(value); i++ {
		if strings.IndexByte(tokenAlphabet, value[i]) < 0 {
			return h, "", false
		}
	}
	raw, err := tokenEncoding.DecodeString(value)
	if err != nil || len(raw) != tokenBytes {
		return h, "", false
	}
	return sha256.Sum256(raw), csrfToken(raw), true
}

func (m *Manager) fromRequest(r *http.Request) (h store.TokenHash, csrf string, ok bool) {
	c, err := r.Cookie(m.name)
	if err != nil {
		return store.TokenHash{}, "", false
	}
	return parseToken(c.Value)
}

func (m *Manager) setCookie(w http.ResponseWriter, token string, authenticatedAt time.Time) {
	c := &http.Cookie{Name: m.name, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: m.sameSite}
	if m.persistent {
		c.MaxAge = max(1, int(authenticatedAt.Add(m.absolute).Sub(m.now())/time.Second))
	}
	http.SetCookie(w, c)
}

func (m *Manager) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: m.name, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: m.sameSite, MaxAge: -1})
}

func (m *Manager) view(s store.Session, csrf string) *Session {
	expires := s.LastSeenAt.Add(m.idle)
	if abs := s.AuthenticatedAt.Add(m.absolute); abs.Before(expires) {
		expires = abs
	}
	return &Session{
		AccountID: s.AccountID, Method: s.Method, Address: s.Address, AuthenticatedAt: s.AuthenticatedAt,
		LastSeenAt: s.LastSeenAt, ExpiresAt: expires, CSRFToken: csrf, ID: sessionID(s.TokenHash), hash: s.TokenHash,
	}
}

// sessionID wyprowadza z magazynowego skrótu tokenu krótki identyfikator do zdarzeń: skrót skrótu, więc nie
// da się z niego odtworzyć ani tokenu, ani klucza w magazynie.
func sessionID(h store.TokenHash) string {
	sum := sha256.Sum256(append([]byte("goauthgo session id v1\x00"), h[:]...))
	return hex.EncodeToString(sum[:8])
}

func isNotFound(err error) bool {
	var e *store.Error
	return errors.As(err, &e) && e.Code == store.CodeNotFound
}

// Start begins a session for an account that has just authenticated and sets the cookie on w. It always issues a
// new token; a session the request already carries is ended, so a token planted in the browser before sign-in
// gives no access afterwards. Call it only after a successful authentication, never to keep a visitor's state.
func (m *Manager) Start(ctx context.Context, w http.ResponseWriter, r *http.Request, s Start) (*Session, error) {
	if s.AccountID == "" || s.Method == "" {
		return nil, fail(CodeInvalid, "a session needs an account and an authentication method")
	}
	now := m.now()
	if m.max > 0 {
		if err := m.makeRoom(ctx, r, s.AccountID); err != nil {
			return nil, err
		}
	}
	token, hash, csrf := newToken()
	rec := store.Session{
		TokenHash: hash, AccountID: s.AccountID, AuthenticatedAt: now, LastSeenAt: now, Method: s.Method, Address: s.Address,
	}
	if err := m.store.CreateSession(ctx, rec); err != nil {
		return nil, storeFailure(err)
	}
	if old, _, ok := m.fromRequest(r); ok {
		if err := m.store.DeleteSession(ctx, old); err != nil {
			m.store.DeleteSession(ctx, hash)
			return nil, storeFailure(err)
		}
	}
	m.setCookie(w, token, now)
	return m.view(rec, csrf), nil
}

// live zwraca sesje konta, które nie minęły żadnego limitu czasu, od najstarszego uwierzytelnienia.
func (m *Manager) live(ctx context.Context, accountID string) ([]store.Session, error) {
	all, err := m.store.AccountSessions(ctx, accountID)
	if err != nil {
		return nil, storeFailure(err)
	}
	now, list := m.now(), all[:0]
	for _, rec := range all {
		if now.Sub(rec.LastSeenAt) < m.idle && now.Sub(rec.AuthenticatedAt) < m.absolute {
			list = append(list, rec)
		}
	}
	return list, nil
}

// makeRoom pilnuje limitu sesji konta przed założeniem nowej: sesja, którą żądanie już niesie, nie liczy się,
// bo Start ją zastąpi.
func (m *Manager) makeRoom(ctx context.Context, r *http.Request, accountID string) error {
	list, err := m.live(ctx, accountID)
	if err != nil {
		return err
	}
	if old, _, ok := m.fromRequest(r); ok {
		for i, rec := range list {
			if rec.TokenHash == old {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
	}
	if len(list) >= m.max && m.refuse {
		return fail(CodeLimit, "the account has as many sessions as it may have")
	}
	for ; len(list) >= m.max; list = list[1:] {
		if err := m.store.DeleteSession(ctx, list[0].TokenHash); err != nil && !isNotFound(err) {
			return storeFailure(err)
		}
	}
	return nil
}

// List returns the sessions of the account of s that have not passed a time limit, oldest authentication first.
// The one whose ID equals s.ID is the session of the caller. The sessions returned carry no CSRF token and
// cannot be used in place of a loaded session.
func (m *Manager) List(ctx context.Context, s *Session) ([]*Session, error) {
	list, err := m.live(ctx, s.AccountID)
	if err != nil {
		return nil, err
	}
	out := make([]*Session, len(list))
	for i, rec := range list {
		out[i] = m.view(rec, "")
		out[i].hash = store.TokenHash{}
	}
	return out, nil
}

// EndByID ends the session of the account of s that has the given ID, as listed by [Manager.List], and reports
// whether there was one. It does not touch the cookie; to end the session of the caller use [Manager.End].
func (m *Manager) EndByID(ctx context.Context, s *Session, id string) (bool, error) {
	all, err := m.store.AccountSessions(ctx, s.AccountID)
	if err != nil {
		return false, storeFailure(err)
	}
	for _, rec := range all {
		if hmac.Equal([]byte(sessionID(rec.TokenHash)), []byte(id)) {
			if err := m.store.DeleteSession(ctx, rec.TokenHash); err != nil && !isNotFound(err) {
				return false, storeFailure(err)
			}
			return true, nil
		}
	}
	return false, nil
}

// Load returns the session of the request. It fails with [CodeNone] when the request carries no session the
// store knows, and with [CodeExpired] when the session has passed a time limit; an expired session is removed
// from the store. Activity is recorded at most once per [Config.TouchInterval].
func (m *Manager) Load(ctx context.Context, r *http.Request) (*Session, error) {
	hash, csrf, ok := m.fromRequest(r)
	if !ok {
		return nil, fail(CodeNone, "the request carries no session")
	}
	return m.load(ctx, hash, csrf)
}

func (m *Manager) load(ctx context.Context, hash store.TokenHash, csrf string) (*Session, error) {
	rec, err := m.store.Session(ctx, hash)
	if isNotFound(err) {
		return nil, fail(CodeNone, "the request carries no session")
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	now := m.now()
	if now.Sub(rec.LastSeenAt) >= m.idle || now.Sub(rec.AuthenticatedAt) >= m.absolute {
		if m.expired != nil {
			limit := "idle"
			if now.Sub(rec.AuthenticatedAt) >= m.absolute {
				limit = "absolute"
			}
			if err := m.expired(ctx, m.view(rec, ""), limit); err != nil {
				return nil, storeFailure(err)
			}
		}
		if err := m.store.DeleteSession(ctx, hash); err != nil {
			return nil, storeFailure(err)
		}
		return nil, fail(CodeExpired, "the session has expired")
	}
	if now.Sub(rec.LastSeenAt) >= m.touch {
		err := m.store.TouchSession(ctx, hash, now)
		if isNotFound(err) { // zakończona między odczytem a zapisem
			return nil, fail(CodeNone, "the request carries no session")
		}
		if err != nil {
			return nil, storeFailure(err)
		}
		rec.LastSeenAt = now
	}
	return m.view(rec, csrf), nil
}

// Renew replaces the token of the session of the request after the user has authenticated again: the old token
// stops working, both time limits start anew and the method becomes the one given. It fails like [Manager.Load]
// when the request carries no valid session.
func (m *Manager) Renew(ctx context.Context, w http.ResponseWriter, r *http.Request, method string) (*Session, error) {
	if method == "" {
		return nil, fail(CodeInvalid, "a session needs an authentication method")
	}
	old, oldCSRF, ok := m.fromRequest(r)
	if !ok {
		return nil, fail(CodeNone, "the request carries no session")
	}
	cur, err := m.load(ctx, old, oldCSRF)
	if err != nil {
		return nil, err
	}
	now := m.now()
	token, hash, csrf := newToken()
	rec := store.Session{
		TokenHash: hash, AccountID: cur.AccountID, AuthenticatedAt: now, LastSeenAt: now, Method: method, Address: cur.Address,
	}
	if err := m.store.ReplaceSession(ctx, old, rec); err != nil {
		if isNotFound(err) {
			return nil, fail(CodeNone, "the request carries no session")
		}
		return nil, storeFailure(err)
	}
	m.setCookie(w, token, now)
	return m.view(rec, csrf), nil
}

// End ends the session of the request and tells the browser to delete the cookie. A token copied before the
// sign-out gives no access afterwards. A request without a session is not an error: the cookie is cleared anyway.
func (m *Manager) End(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	m.clearCookie(w)
	if hash, _, ok := m.fromRequest(r); ok {
		if err := m.store.DeleteSession(ctx, hash); err != nil {
			return storeFailure(err)
		}
	}
	return nil
}

// Discard ends the session s and tells the browser to delete the cookie. It is for an operation that has just
// started or renewed s and then cannot complete.
func (m *Manager) Discard(ctx context.Context, w http.ResponseWriter, s *Session) error {
	m.clearCookie(w)
	if err := m.store.DeleteSession(ctx, s.hash); err != nil {
		return storeFailure(err)
	}
	return nil
}

// Revoke ends the session s in the store without touching the cookie, for code that has no response to write
// to. The cookie the browser still holds gives no access afterwards.
func (m *Manager) Revoke(ctx context.Context, s *Session) error {
	if err := m.store.DeleteSession(ctx, s.hash); err != nil {
		return storeFailure(err)
	}
	return nil
}

type contextKey struct{}

// NewContext returns a context that carries the session s. The middleware of the package httpauth puts the
// session of the request into the context of the request this way.
func NewContext(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, contextKey{}, s)
}

// FromContext returns the session carried by ctx, or nil.
func FromContext(ctx context.Context) *Session {
	s, _ := ctx.Value(contextKey{}).(*Session)
	return s
}

// EndOthers ends every session of the account of s except s itself and returns how many it ended. Offer it to
// the user after a change of the password or of the second factor.
func (m *Manager) EndOthers(ctx context.Context, s *Session) (int, error) {
	return m.count(m.store.DeleteAccountSessions(ctx, s.AccountID, s.hash))
}

// EndAccount ends every session of the account and returns how many it ended. It is for an administrator, and
// for the application when an account is locked or disabled or its password is reset.
func (m *Manager) EndAccount(ctx context.Context, accountID string) (int, error) {
	return m.count(m.store.DeleteAccountSessions(ctx, accountID))
}

// EndAll ends every session of every account and returns how many it ended. It is for an administrator.
func (m *Manager) EndAll(ctx context.Context) (int, error) {
	return m.count(m.store.DeleteAllSessions(ctx))
}

// Sweep removes the sessions that have passed a time limit and returns how many it removed. Expired sessions are
// refused whether or not they have been swept; call Sweep periodically to keep the store small.
func (m *Manager) Sweep(ctx context.Context) (int, error) {
	now := m.now()
	// granice magazynu są wyłączne, a sesja wygasa dokładnie w chwili upływu limitu
	return m.count(m.store.DeleteSessionsBefore(ctx, now.Add(-m.idle+time.Microsecond), now.Add(-m.absolute+time.Microsecond)))
}

func (m *Manager) count(n int, err error) (int, error) {
	if err != nil {
		return 0, storeFailure(err)
	}
	return n, nil
}
