// Package gosigngo connects goauthgo to the signing ceremony of gosigngo: it implements
// [ceremony.Reauthenticator] with [flow.Flow.ConfirmIdentity], so that an electronic signature is executed only
// after the signer has given the password, and the one-time code when the account has a second factor, in the
// session of the request.
//
// It is a module of its own, because the library module of goauthgo has no dependencies and gosigngo does not
// import goauthgo either.
//
// The session travels in the context: call the Signer of gosigngo with the context of a request that passed the
// middleware of the package httpauth (or with [session.NewContext]), and build the session of the signing
// request with [Session]. A request to sign whose session is not the session of the context is refused, so a
// handler cannot sign for a session other than the one the browser presented.
//
// Failed attempts are counted on the session and reported as events by goauthgo; after too many the session is
// ended. Passwords and codes are read from the ceremony's Secret only here and are handed to goauthgo, which
// never puts them into errors or events.
package gosigngo

import (
	"context"
	"errors"

	"github.com/polestorm/goauthgo/flow"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/gosigngo/ceremony"
)

// The errors of the adapter itself; the errors of the check are those of the package flow ([*flow.Error]).
var (
	// ErrSession: the context carries no session, or not the session named in the signing request.
	ErrSession = errors.New("gosigngo adapter: the signing request does not belong to the session of the request")
	// ErrName: the application could not give the printed name of the signer.
	ErrName = errors.New("gosigngo adapter: the printed name of the signer is not available")
	// ErrConfig: the configuration lacks the flow or the name function.
	ErrConfig = errors.New("gosigngo adapter: the configuration needs a flow and a name function")
)

// Config configures a [Reauthenticator]. Both fields are required.
type Config struct {
	// Flow checks the credentials.
	Flow *flow.Flow
	// Name returns the printed name of the owner of the account as it is now; it goes into the signature.
	// goauthgo knows accounts only by identifier and login, so the application supplies the name.
	Name func(ctx context.Context, accountID string) (string, error)
}

// Reauthenticator implements [ceremony.Reauthenticator]. It is safe for concurrent use.
type Reauthenticator struct {
	flow *flow.Flow
	name func(context.Context, string) (string, error)
}

var _ ceremony.Reauthenticator = (*Reauthenticator)(nil)

// New returns a Reauthenticator, or [ErrConfig].
func New(c Config) (*Reauthenticator, error) {
	if c.Flow == nil || c.Name == nil {
		return nil, ErrConfig
	}
	return &Reauthenticator{flow: c.Flow, name: c.Name}, nil
}

// Session returns the session of a signing request for the goauthgo session s.
func Session(s *session.Session) ceremony.Session {
	if s == nil {
		return ceremony.Session{}
	}
	return ceremony.Session{ID: s.ID, AccountID: s.AccountID}
}

// Reauthenticate checks the credentials against the account of the session carried by ctx. With
// [ceremony.AllComponents] it checks the password and, when the account has a second factor, the code; with
// [ceremony.OneComponent] the password alone. The method it returns is "password", "password+totp" or
// "password+backup".
func (a *Reauthenticator) Reauthenticate(ctx context.Context, sess ceremony.Session, cred ceremony.Credentials, required ceremony.Components) (ceremony.Authentication, error) {
	s := session.FromContext(ctx)
	if s == nil || sess.ID == "" || s.ID != sess.ID || s.AccountID != sess.AccountID {
		return ceremony.Authentication{}, ErrSession
	}
	need := flow.AllComponents // nieznana wartość znaczy pełne sprawdzenie
	if required == ceremony.OneComponent {
		need = flow.OneComponent
	}
	c, err := a.flow.ConfirmIdentity(ctx, s, flow.Credentials{Password: cred.Password.Reveal(), Code: cred.Code.Reveal()}, need)
	if err != nil {
		return ceremony.Authentication{}, err
	}
	name, err := a.name(ctx, c.AccountID)
	if err != nil || name == "" {
		return ceremony.Authentication{}, errors.Join(ErrName, err)
	}
	return ceremony.Authentication{AccountID: c.AccountID, Name: name, Method: c.Method}, nil
}
