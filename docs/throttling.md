# Limits on failed attempts

What the library counts, what happens at each threshold, the defaults, and how an account is protected from
someone who fails on purpose to lock its owner out. The mechanism is the package `throttle`; the operations of
`flow` apply it. This page answers OWASP ASVS 5.0.0 V6.1.1; the requirement is `THR-007` and a test keeps the
numbers below equal to the defaults in the code.

## What is counted

| Counter | Counted for | Policy | Used by |
|---|---|---|---|
| `password` | each login, with or without an account | account | sign-in, password change |
| `totp` | each account | account | sign-in with a one-time code, confirming a new generator, password reset of an account with a second factor |
| `backup` | each account | account | sign-in or password reset with a backup code |
| `reauth` | each session | account, plus the limit of the session below | re-authentication, confirming identity before a signature |
| client address | each client address, across all accounts | address | every failed sign-in, whatever the factor |
| `reset-request-login` | each login | address | requests for a password reset |
| `reset-request-address` | each client address | address | requests for a password reset |
| `reset-use-address` | each client address | address | uses of a reset token |

The attempt is counted before the secret is checked, so of several requests arriving at the same moment only as
many are checked as the counter allows. A success clears the counter of the factor that was used; it does not
clear the counter of the address.

## The account policy

Default (`throttle.DefaultAccountPolicy`): 3 free failures, then a delay before the next attempt that starts at
30 seconds and doubles up to 1 hour, and a lock at 100 failures in a row. Nothing is forgotten without a success.

- A delay passes by itself. While it lasts every attempt is refused with `login-wait` and `RetryAfter`, without
  checking the secret, so a refused attempt costs no hashing and is not counted.
- A lock stays until the counter is cleared: by an administrator (`Flow.Unlock`), or by a password reset for the
  `password` counter. 100 is the greatest limit NIST SP 800-63B-4 section 3.2.2 allows; `throttle.New` refuses a
  larger one.
- The counters of the three factors are separate: a locked one-time code does not lock the backup codes or the
  password.

## The address policy

Default (`throttle.DefaultAddressPolicy`): 10 free failures, then a delay from 5 seconds doubling up to 15
minutes, no lock, forgotten after 30 minutes without a failure. It slows one client trying one password on many
accounts. The address is the host part of `RemoteAddr` unless the application gives `flow.Config.Address`;
behind a reverse proxy the application must give it, or every user shares one counter.

## Re-authentication

Failed re-authentications are counted for the session, apart from sign-in, so whoever holds a stolen session
cannot delay or lock the password of its owner. The fifth failure in a row ends the session
(`flow.Config.ReauthAttempts`, default 5).

## Password reset

Requests for a reset and uses of a reset token are only delayed, by the address policy, and never locked. The
limit for a login works the same whether the login has an account or not, so it does not reveal which logins
exist.

## Protection against malicious lockout

Anyone who knows a login can fail on purpose. What that costs the owner, with the defaults:

- After 4 failures the owner waits too, at most 1 hour after the last failure, because the delay belongs to the
  login and not to the client. This is the price of not letting an attacker spread guesses over many addresses.
- To lock the password the attacker needs 100 failures in a row, which the delays stretch to almost four days;
  one successful sign-in of the owner in that time starts the count again. Every refused attempt is reported
  as the security event `login-failed` with its reason (`login-wait`, then `login-locked`), so the application
  can see the attack long before the lock.
- A lock is lifted by an administrator or by a password reset, which the owner can start alone.
- The address policy never locks, so an attacker cannot shut out the users behind a shared address for longer
  than 15 minutes after the last failure.
- A refusal because the server is busy hashing (`login-busy`) is not counted as a failure.

An application that prefers availability can raise `Free` or lower `MaxDelay`; one that prefers resistance can
lower `Limit`. CAPTCHAs, device recognition and blocking of address ranges are outside the library
([caller responsibilities](caller-responsibilities.md), `CR-009`).

## Unused counters

`Limiter.Sweep` removes counters that have not changed for a given time and are not locked; a lock is never
swept away.
