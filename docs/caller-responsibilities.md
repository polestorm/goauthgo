# What the calling application must do

Status: 2026-11-30, draft written with the standards map in stage 0, before any code. Each stage reviews the items
that belong to it; the list is complete only when [requirements/standards.md](../requirements/standards.md) is
accepted.

`goauthgo` hashes and checks passwords, keeps sessions, limits attempts, checks one-time codes and reports security
events. It does not serve pages, does not store anything by itself, does not send mail and does not decide who may
do what. The standards it is written from (OWASP ASVS 5.0.0 level 2, NIST SP 800-63B-4, 21 CFR Part 11 §11.300,
EU GMP Annex 11 clause 12) also ask for things that only the application, or the organisation that runs it, can do.
This page lists them. Each item has an identifier (`CR-nnn`); the standards map names, for every point of the
standards, the library requirements that implement it and the items of this page that complete it. The test
`TestStandardsCoverage` keeps the two files consistent.

An application that uses `goauthgo` is not compliant because of that. It is compliant when it also does what is
listed here and can show it.

| Id | The caller's responsibility | Standard |
|---|---|---|
| CR-001 | Serve the application only over TLS with a valid certificate and never fall back to plain HTTP after authentication. Passwords, codes and session cookies travel only through that channel. | NIST 2.1.2, 2.2.2, 3.1.1.2, 5.1 |
| CR-002 | Build the forms: password fields use `type=password`, pasting and password managers are allowed, the user may be offered a way to show the password, and the page that rejects a password shows the reason the library returned and gives guidance on choosing a strong one. | ASVS V6.2.6, V6.2.7; NIST 3.1.1.2 |
| CR-003 | Put a visible way to log out on every page that requires authentication. | ASVS V7.4.4 |
| CR-004 | Keep the audit trail. The library reports every security event to the event hook with a fixed code; the application must write the events to a secure, time-stamped record, review it, and report attempts at unauthorised use to the security unit, and where appropriate to management, without delay. | Part 11 §11.300(d); Annex 11 12.3, 12.4; NIST 4.1 |
| CR-005 | Implement the stores, or run the supplied one, on storage with restricted access; protect the TOTP secrets the library hands to the store (the store interface allows encryption with a key kept apart from the database); back the data up. | NIST 3.1.4.2 |
| CR-006 | Deliver messages. The library hands reset tokens and notifications of account events to the caller's mail interface; the application must send them, keep the notification addresses of each account (NIST asks for at least two), verify a new address before using it, and tell the recipient what to do if they did not cause the event. | NIST 4.1.2.1, 4.2.1.2, 4.2.3, 4.6 |
| CR-007 | Verify the identity of a person before creating an account for them and again, at the same level, when they have lost a factor and an administrator resets or removes it. Document any recovery method that the library does not provide. | ASVS V6.4.4; NIST 4.2.1, 4.2.2.2 |
| CR-008 | Keep accounts personal: one person, one account, no shared accounts, and no default accounts created by installation scripts or seed data. | ASVS V6.3.2; Part 11 §11.300(a) |
| CR-009 | Choose and document the configuration: limits on attempts and how they avoid malicious lock-out, inactivity and absolute session timeouts with the reason for any deviation from NIST, the number of parallel sessions, whether the second factor is required, and every way of authenticating that the application offers. | ASVS V6.1.1, V6.1.3, V6.3.3, V6.3.4, V7.1.1, V7.1.2; NIST 5.2; Annex 11 12.2 |
| CR-010 | Document a list of context-specific words (names of the organisation, the product, systems, departments) and pass it to the library, which then refuses them as passwords. | ASVS V6.1.2, V6.2.11 |
| CR-011 | Review accounts and credentials periodically: deactivate the accounts of people who left or changed role, and recall or revise identifiers and passwords as the organisation's procedure says. | Part 11 §11.300(b) |
| CR-012 | Follow loss management procedures for devices that generate codes: tell users how to protect them, remove a lost or compromised factor at once when it is reported, issue a replacement under control, and test such devices initially and periodically. | Part 11 §11.300(c), (e); NIST 3.2.1, 4.3 |
| CR-013 | Offer a phishing-resistant way to authenticate where NIST AAL2 is claimed. Version 1 of the library has passwords and TOTP only, and neither is phishing-resistant; an application that must meet AAL2 in full has to add such an authenticator (for example WebAuthn) itself. | NIST 2.2.2, 3.2.5 |
| CR-014 | Restrict access to the system to authorised persons by physical and logical controls, and decide who may do what: the library authenticates and does not authorise. | Annex 11 12.1 |
| CR-015 | Provide a correct clock. Session timeouts and TOTP checks use the clock the application gives the library; it must be synchronised and protected from change by users. | NIST 3.1.4.2, 5.2 |
| CR-016 | Put every handler behind the library's middleware, change state only in handlers for methods other than GET, HEAD and OPTIONS, and do not rely on CORS preflight to protect them. Behind a reverse proxy, pass the original `Origin`, `Sec-Fetch-Site` and `Host` header fields and the client address unchanged. When the second factor is required (`flow.Config.RequireSecondFactor`), show a session for which `Flow.EnrollmentRequired` is true only the pages that set up the generator and the sign-out. | ASVS V3.5.2, V3.5.3 |
| CR-017 | Run the organisational side: baseline security controls for the system, a records retention policy, a privacy risk assessment (also for any session monitoring) and a way for users to raise problems. | NIST 2.4.1–2.4.4, 5.3 |
| CR-018 | Supply a set of breached passwords if the application must check against one. The library embeds a list of common passwords and takes a larger set from the caller; it never calls an online service. | ASVS V6.2.12 |
| CR-019 | Meet the requirements of any mechanism the library does not provide, if the application adds it: codes by SMS or telephone, other out-of-band codes, an external identity provider, single sign-on. | ASVS V6.6.1–V6.6.3, V6.8.1–V6.8.4, V7.1.3, V7.6.1, V7.6.2 |
| CR-020 | Set the security headers of the responses: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options` and `Referrer-Policy`. The library sets the attributes of its own cookie and no response headers of this kind; `cmd/demo` shows one set of values. | ASVS V3.4.1, V3.4.3–V3.4.5 |
