# Security events

Status: 2026-12-08, stage 8.

The operations of the package `flow` report every security-relevant outcome to the function the application
gives them (`flow.Config.Events`) before they return; if that function returns an error, the operation fails.
An event carries its code, the time, the account when it is known, a reference to the session (not the token),
the client address, and for some codes the fields named below. It never contains a password, a code, a token or
a secret. "Notify" means the event asks the application to tell the owner of the account at `NotifyLogins`.

The test `TestCatalog` of the package `event` keeps this table equal to the code.

| Code | Constant | When | Fields | Notify |
|---|---|---|---|---|
| `login-succeeded` | `event.LoginSucceeded` | A user signed in. | `Method`, `SessionID`, `Address` | no |
| `login-failed` | `event.LoginFailed` | A sign-in was refused. | `Reason` (the code of the refusal, such as `login-failed`, `login-wait`, `login-locked`, `login-code-failed`), `AccountID` when the login has an account, `Address` | no |
| `logout` | `event.Logout` | A user signed out. | `SessionID` | no |
| `password-changed` | `event.PasswordChanged` | The owner changed the password. | `SessionID` | yes |
| `reset-requested` | `event.ResetRequested` | A password reset was asked for a login. | `AccountID` is empty when no active account has the login | no |
| `reset-issued` | `event.ResetIssued` | An administrator issued a reset token. | `Actor` | yes |
| `reset-completed` | `event.ResetCompleted` | The password was set with a reset token. | `Address` | yes |
| `reset-failed` | `event.ResetFailed` | A reset token was refused. | `Reason`, `AccountID` when the token belonged to an account | no |
| `totp-enabled` | `event.TOTPEnabled` | A one-time password generator was confirmed. | `SessionID` | yes |
| `totp-disabled` | `event.TOTPDisabled` | The owner removed the generator. | `SessionID` | yes |
| `totp-removed` | `event.TOTPRemoved` | An administrator removed the generator. | `Actor` | yes |
| `backup-codes-issued` | `event.BackupCodesIssued` | A new set of backup codes was made. | `SessionID` | yes |
| `backup-code-used` | `event.BackupCodeUsed` | A backup code was used to sign in or to reset the password. | `Address` | yes |
| `account-created` | `event.AccountCreated` | An account was created. | `Actor`, `NewLogin` | no |
| `account-state-changed` | `event.AccountStateChanged` | The account was locked, unlocked or closed, or its password was marked as one that must be changed. | `Actor`, `Detail` (`active`, `locked`, `disabled`, `password-change-required`) | yes |
| `factor-unlocked` | `event.FactorUnlocked` | An administrator cleared the counter of failed attempts of a factor. | `Actor`, `Detail` (the factor) | no |
| `login-changed` | `event.LoginChanged` | The login of the account changed. | `OldLogin`, `NewLogin`, `SessionID` | yes, both logins |
| `login-reassigned` | `event.LoginReassigned` | An administrator gave the login of a closed account to another account. | `Actor`, `OtherAccountID` (the closed account), `OldLogin`, `NewLogin` | yes, both logins |
| `reauth-succeeded` | `event.ReauthSucceeded` | The owner of a session proved their identity again. | `Method`, `SessionID`, `Detail` (`session-renewed` after `Reauthenticate`, `confirmed` after `ConfirmIdentity`), `Address` for `session-renewed` | no |
| `reauth-failed` | `event.ReauthFailed` | A re-authentication was refused, or a change of the password was refused because the current password was wrong. | `Reason` (such as `login-failed`, `login-code-failed`, `login-wait`, `reauth-session-ended`), `SessionID`, `Detail` (`session-ended` when the session was ended, `password-change` for a refused change of the password) | no |
| `sessions-ended` | `event.SessionsEnded` | The owner ended the other sessions of the account, or one of them. | `SessionID` (the session that stays), `Detail` (`one` when a single session was ended) | no |
| `session-expired` | `event.SessionExpired` | A request arrived with a session that had passed a time limit. | `SessionID`, `Detail` (`idle` or `absolute`) | no |

The expiry of a session is reported by the session manager, not by `flow`: give `session.Config.Expired` the
function `flow.SessionExpired(sink, now)`. It reports a session when its owner comes back after the limit; a
session removed by `Sweep` before that is not reported, and two requests arriving at the same moment may report
one session twice.
