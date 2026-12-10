// Package event defines the security events the library reports, for the audit trail of the application and
// for notices to account owners.
//
// The operations of the package flow hand every event to the function the application gives them (a [Sink])
// before they return. If the sink returns an error, the operation fails: nothing security-relevant happens
// without a record. An event never contains a password, a code, a token or a secret.
//
// The application writes the events to its audit trail, and for events with Notify set it tells the owner of
// the account at the addresses in NotifyLogins. All codes are listed in docs/events.md.
package event

import (
	"context"
	"time"
)

// Code is the stable identifier of a kind of event.
type Code string

// The codes of all events.
const (
	// LoginSucceeded: a user signed in. Method says how.
	LoginSucceeded Code = "login-succeeded"
	// LoginFailed: a sign-in was refused. Reason is the code of the refusal; AccountID is set when the login
	// belongs to an account.
	LoginFailed Code = "login-failed"
	// Logout: a user signed out.
	Logout Code = "logout"
	// PasswordChanged: the owner changed the password of the account.
	PasswordChanged Code = "password-changed"
	// ResetRequested: a password reset was asked for a login. AccountID is empty when no account has it.
	ResetRequested Code = "reset-requested"
	// ResetIssued: an administrator issued a reset token for an account.
	ResetIssued Code = "reset-issued"
	// ResetCompleted: the password of the account was set with a reset token.
	ResetCompleted Code = "reset-completed"
	// ResetFailed: a reset token was refused. Reason is the code of the refusal.
	ResetFailed Code = "reset-failed"
	// TOTPEnabled: a one-time password generator was confirmed for the account.
	TOTPEnabled Code = "totp-enabled"
	// TOTPDisabled: the owner removed the generator of the account.
	TOTPDisabled Code = "totp-disabled"
	// TOTPRemoved: an administrator removed the generator of the account.
	TOTPRemoved Code = "totp-removed"
	// BackupCodesIssued: a new set of backup codes was made for the account.
	BackupCodesIssued Code = "backup-codes-issued"
	// BackupCodeUsed: a backup code was used to sign in or to reset the password.
	BackupCodeUsed Code = "backup-code-used"
	// AccountCreated: an account was created.
	AccountCreated Code = "account-created"
	// AccountStateChanged: the state of the account changed. Detail is the new state.
	AccountStateChanged Code = "account-state-changed"
	// FactorUnlocked: an administrator cleared the counter of failed attempts of a factor. Detail is the factor.
	FactorUnlocked Code = "factor-unlocked"
	// LoginChanged: the login of the account changed. OldLogin and NewLogin say from what to what.
	LoginChanged Code = "login-changed"
	// LoginReassigned: an administrator gave the login of a closed account to another account. AccountID is
	// the account that received it, OtherAccountID the closed account.
	LoginReassigned Code = "login-reassigned"
	// ReauthSucceeded: the owner of a session proved their identity again, to renew the session or to sign.
	// Method says what was checked; Detail is "session-renewed" or "confirmed".
	ReauthSucceeded Code = "reauth-succeeded"
	// ReauthFailed: a re-authentication was refused, or a change of the password was refused because the current
	// password was wrong. Reason is the code of the refusal; Detail is "session-ended" when the failure ended the
	// session and "password-change" for a refused change of the password.
	ReauthFailed Code = "reauth-failed"
	// SessionsEnded: the owner ended the other sessions of the account, or one of them (Detail is then "one").
	// SessionID is the session that stays.
	SessionsEnded Code = "sessions-ended"
	// SessionExpired: a request arrived with a session that had passed a time limit. Detail is "idle" or
	// "absolute".
	SessionExpired Code = "session-expired"
)

// Event is one security event.
type Event struct {
	// Code says what happened.
	Code Code
	// At is when it happened, by the clock of the library.
	At time.Time
	// AccountID is the account concerned, or empty when it is not known.
	AccountID string
	// Actor is who did it when that is not the owner of the account: the identifier the application gave for
	// the administrator. Empty means the owner, or an unauthenticated visitor.
	Actor string
	// SessionID identifies the session in which it happened ([github.com/polestorm/goauthgo/session.Session.ID]),
	// or is empty. It is not the session token and cannot be used as one.
	SessionID string
	// Address is the client address, when the operation had a request.
	Address string
	// Method is how the user authenticated, for sign-in events.
	Method string
	// Reason is the fixed code of a refusal, for events that report one.
	Reason string
	// Detail is a short fixed word that completes the code, such as the new state of an account.
	Detail string
	// OldLogin and NewLogin are set for LoginChanged and LoginReassigned.
	OldLogin string
	NewLogin string
	// OtherAccountID is the second account of LoginReassigned.
	OtherAccountID string
	// Notify says that the owner of the account should be told.
	Notify bool
	// NotifyLogins are the logins (e-mail addresses) to tell; for a change of the login both the old and the
	// new one.
	NotifyLogins []string
}

// Sink receives the events. It is called before the operation returns; an error makes the operation fail.
type Sink func(ctx context.Context, e Event) error
