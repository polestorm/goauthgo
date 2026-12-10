package flow

import (
	"context"

	"github.com/polestorm/goauthgo/event"
	"github.com/polestorm/goauthgo/session"
)

// EnrollmentRequired reports whether the session is restricted because the application requires a second
// factor ([Config.RequireSecondFactor]) and the session was started with the password alone. The application
// shows such a session only the pages that set up the generator and the sign-out.
func (f *Flow) EnrollmentRequired(s *session.Session) bool {
	return f.second && s != nil && s.Method == MethodPassword
}

// enrolled odmawia sesji ograniczonej polityką wymaganego drugiego składnika.
func (f *Flow) enrolled(s *session.Session) error {
	if f.EnrollmentRequired(s) {
		return fail(CodeEnrollRequired, "the account must set up a second factor first")
	}
	return nil
}

// Sessions returns the sessions of the account of s that have not passed a time limit, oldest authentication
// first, with the time of sign-in, the last activity and the client address. The one whose ID equals s.ID is
// the session of the caller.
func (f *Flow) Sessions(ctx context.Context, s *session.Session) ([]*session.Session, error) {
	if s == nil {
		return nil, fail(CodeReauth, "the operation needs a session")
	}
	if err := f.enrolled(s); err != nil {
		return nil, err
	}
	list, err := f.sessions.List(ctx, s)
	if err != nil {
		return nil, unavailable(err)
	}
	return list, nil
}

// EndSession ends another session of the account of s, chosen by its ID from [Flow.Sessions], and reports
// whether there was one. It needs a recent authentication ([CodeReauth]). To end the session of the caller use
// [Flow.Logout]; with its own ID EndSession fails with [CodeInvalid].
func (f *Flow) EndSession(ctx context.Context, s *session.Session, id string) (bool, error) {
	if s == nil || f.now().Sub(s.AuthenticatedAt) > f.fresh {
		return false, fail(CodeReauth, "the operation needs a recent authentication")
	}
	if err := f.enrolled(s); err != nil {
		return false, err
	}
	if id == s.ID {
		return false, fail(CodeInvalid, "the session of the caller is ended by signing out")
	}
	ended, err := f.sessions.EndByID(ctx, s, id)
	if err != nil {
		return false, unavailable(err)
	}
	if !ended {
		return false, nil
	}
	return true, f.emit(ctx, event.Event{Code: event.SessionsEnded, AccountID: s.AccountID, SessionID: s.ID, Detail: "one"})
}

// redacted jest tym, co typy niosące sekret wypisują zamiast swojej treści.
const redacted = "[redacted]"

// String returns a fixed word instead of the credentials, so that printing the value with the package fmt or
// logging it as text does not reveal the password or the code.
func (Credentials) String() string { return redacted }

// GoString returns a fixed word, for the same reason as [Credentials.String].
func (Credentials) GoString() string { return redacted }

// String returns a fixed word instead of the secret of the generator; see [Credentials.String].
func (Enrollment) String() string { return redacted }

// GoString returns a fixed word; see [Credentials.String].
func (Enrollment) GoString() string { return redacted }

// String returns a fixed word instead of the reset token; see [Credentials.String].
func (ResetMessage) String() string { return redacted }

// GoString returns a fixed word; see [Credentials.String].
func (ResetMessage) GoString() string { return redacted }
