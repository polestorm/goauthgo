package flow

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"net/http"
	"strings"

	"github.com/polestorm/goauthgo/event"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/totp"
)

// BackupCodes is how many backup codes an account gets.
const BackupCodes = 10

// Kod zapasowy: 15 losowych bajtów (120 bitów) zapisanych w Base32 jako 24 znaki w sześciu grupach. Przy takiej
// długości wolno go przechowywać jako zwykły skrót (ASVS V6.5.2, NIST SP 800-63B-4 pkt 3.1.2.2: od 112 bitów).
const (
	backupBytes = 15
	backupChars = 24
)

var backupEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func newBackupCode() string {
	raw := make([]byte, backupBytes)
	rand.Read(raw) // never fails: crypto/rand aborts the program when the system has no randomness
	s := backupEncoding.EncodeToString(raw)
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(s[i : i+4])
	}
	return b.String()
}

// cleanCode usuwa z kodu spacje i myślniki i zamienia litery na wielkie.
func cleanCode(code string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(code))
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// backupHash liczy skrót kodu zapasowego związany z kontem.
func backupHash(accountID, code string) store.CodeHash {
	return sha256.Sum256([]byte("goauthgo backup code v1\x00" + accountID + "\x00" + code))
}

func params(gen store.TOTP) totp.Params {
	return totp.Params{Algorithm: totp.Algorithm(gen.Algorithm), Digits: gen.Digits, Period: gen.Period}
}

func (f *Flow) secret(gen store.TOTP) ([]byte, error) {
	if f.open == nil {
		return gen.Secret, nil
	}
	return f.open(gen.Secret)
}

// secondFactor sprawdza kod jednorazowy albo zapasowy konta z potwierdzonym generatorem i zwraca sposób
// uwierzytelnienia do zapisania w sesji.
func (f *Flow) secondFactor(ctx context.Context, gen store.TOTP, code, address string) (string, error) {
	code = cleanCode(code)
	if code == "" {
		return "", fail(CodeSecondFactor, "the account needs a one-time code")
	}
	wrong := func() (string, error) {
		if err := f.limiter.Fail(ctx, address); err != nil {
			return "", unavailable(err)
		}
		return "", fail(CodeCodeFailed, "the code is not right or was already used")
	}
	if !isDigits(code) {
		if err := f.limiter.Begin(ctx, FactorBackup, gen.AccountID, address); err != nil {
			return "", throttled(err, FactorBackup)
		}
		if len(code) != backupChars {
			return wrong()
		}
		if err := f.factors.UseBackupCode(ctx, gen.AccountID, backupHash(gen.AccountID, code)); err != nil {
			if isNotFound(err) {
				return wrong()
			}
			return "", unavailable(err)
		}
		if err := f.limiter.Succeed(ctx, FactorBackup, gen.AccountID); err != nil {
			return "", unavailable(err)
		}
		return MethodPasswordBackup, nil
	}
	if err := f.limiter.Begin(ctx, FactorTOTP, gen.AccountID, address); err != nil {
		return "", throttled(err, FactorTOTP)
	}
	if err := f.acceptCode(ctx, gen, code, false); err != nil {
		var fe *Error
		if errors.As(err, &fe) && fe.Code == CodeCodeFailed {
			return wrong()
		}
		return "", err
	}
	if err := f.limiter.Succeed(ctx, FactorTOTP, gen.AccountID); err != nil {
		return "", unavailable(err)
	}
	return MethodPasswordTOTP, nil
}

// acceptCode sprawdza kod jednorazowy i zapisuje jego okres jako użyty; kod z okresu już użytego albo
// wcześniejszego jest odrzucany tak samo jak błędny.
func (f *Flow) acceptCode(ctx context.Context, gen store.TOTP, code string, confirm bool) error {
	secret, err := f.secret(gen)
	if err != nil {
		return unavailable(err)
	}
	step, ok := totp.Check(secret, code, f.now(), params(gen), f.window)
	if !ok {
		return fail(CodeCodeFailed, "the code is not right or was already used")
	}
	if err := f.factors.UseTOTPStep(ctx, gen.AccountID, step, confirm); err != nil {
		var se *store.Error
		if errors.As(err, &se) && (se.Code == store.CodeConflict || se.Code == store.CodeNotFound) {
			return fail(CodeCodeFailed, "the code is not right or was already used")
		}
		return unavailable(err)
	}
	return nil
}

// recent sprawdza, że operacja na drugim składniku jest możliwa i że użytkownik uwierzytelnił się niedawno.
func (f *Flow) recent(s *session.Session) error {
	if f.factors == nil {
		return fail(CodeInvalid, "the application has no store for second factors")
	}
	if s == nil || f.now().Sub(s.AuthenticatedAt) > f.fresh {
		return fail(CodeReauth, "the operation needs a recent authentication")
	}
	return nil
}

// Enrollment is what the user needs to set up an authenticator application.
type Enrollment struct {
	// URI is the otpauth:// address to show as a QR code.
	URI string
	// Secret is the secret in Base32, for applications into which it is typed.
	Secret string
}

// EnrollTOTP makes a new secret for the account of the session and returns it for the authenticator
// application. The generator is not in force until [Flow.ConfirmTOTP] has seen a code from it; until then the
// account signs in as before. Calling EnrollTOTP again replaces a secret that was not confirmed. It fails with
// [CodeReauth] when the user did not authenticate recently and with [CodeTOTPEnabled] when the account already
// has a confirmed generator. Show the result once, over HTTPS, and do not log it.
func (f *Flow) EnrollTOTP(ctx context.Context, s *session.Session) (*Enrollment, error) {
	if err := f.recent(s); err != nil {
		return nil, err
	}
	if gen, err := f.factors.TOTP(ctx, s.AccountID); err == nil && gen.Confirmed {
		return nil, fail(CodeTOTPEnabled, "the account already has a one-time password generator")
	} else if err != nil && !isNotFound(err) {
		return nil, unavailable(err)
	}
	acc, err := f.accounts.Account(ctx, s.AccountID)
	if err != nil {
		return nil, unavailable(err)
	}
	secret := totp.NewSecret()
	stored := secret
	if f.seal != nil {
		if stored, err = f.seal(secret); err != nil {
			return nil, unavailable(err)
		}
	}
	gen := store.TOTP{
		AccountID: s.AccountID, Secret: stored, Algorithm: string(f.totp.Algorithm), Digits: f.totp.Digits,
		Period: f.totp.Period, CreatedAt: f.now(),
	}
	if err := f.factors.PutTOTP(ctx, gen); err != nil {
		return nil, unavailable(err)
	}
	// dwukropek rozdziela w adresie wystawcę od konta, więc w nazwie konta go zastępujemy
	key := totp.Key{Issuer: f.issuer, Account: strings.ReplaceAll(acc.Login, ":", "_"), Secret: secret, Params: f.totp}
	return &Enrollment{URI: key.URI(), Secret: totp.EncodeSecret(secret)}, nil
}

// ConfirmTOTP puts the generator made by [Flow.EnrollTOTP] in force after the user has typed a code from the
// authenticator application. From then on the account needs a code at every sign-in. ConfirmTOTP returns the
// backup codes of the account, which are shown this once and are stored only as hashes, and replaces the session
// of the request with a new one whose method is [MethodPasswordTOTP]. It fails with [CodeReauth],
// [CodeTOTPNotEnrolled], [CodeTOTPEnabled], [CodeCodeFailed], [CodeWait] or [CodeLocked].
func (f *Flow) ConfirmTOTP(ctx context.Context, w http.ResponseWriter, r *http.Request, s *session.Session, code string) ([]string, error) {
	if safeMethod(r) {
		return nil, fail(CodeMethod, "confirming a generator must not be done with a GET, HEAD or OPTIONS request")
	}
	if err := f.recent(s); err != nil {
		return nil, err
	}
	gen, err := f.factors.TOTP(ctx, s.AccountID)
	if isNotFound(err) {
		return nil, fail(CodeTOTPNotEnrolled, "the account has no generator waiting for confirmation")
	}
	if err != nil {
		return nil, unavailable(err)
	}
	if gen.Confirmed {
		return nil, fail(CodeTOTPEnabled, "the account already has a one-time password generator")
	}
	if err := f.limiter.Begin(ctx, FactorTOTP, s.AccountID, ""); err != nil {
		return nil, throttled(err, FactorTOTP)
	}
	if err := f.acceptCode(ctx, gen, cleanCode(code), true); err != nil {
		return nil, err
	}
	if err := f.limiter.Succeed(ctx, FactorTOTP, s.AccountID); err != nil {
		return nil, unavailable(err)
	}
	codes, err := f.issueBackupCodes(ctx, s.AccountID)
	if err != nil {
		return nil, err
	}
	renewed, err := f.sessions.Renew(ctx, w, r, MethodPasswordTOTP)
	if err != nil {
		return nil, unavailable(err)
	}
	for _, code := range []event.Code{event.TOTPEnabled, event.BackupCodesIssued} {
		if err := f.emit(ctx, event.Event{Code: code, AccountID: s.AccountID, SessionID: renewed.ID, Notify: true, NotifyLogins: f.logins(ctx, s.AccountID)}); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

func (f *Flow) issueBackupCodes(ctx context.Context, accountID string) ([]string, error) {
	codes := make([]string, BackupCodes)
	hashes := make([]store.CodeHash, BackupCodes)
	for i := range codes {
		codes[i] = newBackupCode()
		hashes[i] = backupHash(accountID, cleanCode(codes[i]))
	}
	if err := f.factors.ReplaceBackupCodes(ctx, accountID, hashes); err != nil {
		return nil, unavailable(err)
	}
	if err := f.limiter.Reset(ctx, FactorBackup, accountID); err != nil {
		return nil, unavailable(err)
	}
	return codes, nil
}

// NewBackupCodes replaces the backup codes of the account of the session and returns the new ones, which are
// shown this once. The old codes stop working. It needs a session that was started recently with the password
// and a one-time code ([MethodPasswordTOTP]); otherwise it fails with [CodeReauth]. It fails with
// [CodeTOTPNotEnrolled] when the account has no confirmed generator.
func (f *Flow) NewBackupCodes(ctx context.Context, s *session.Session) ([]string, error) {
	if err := f.recent(s); err != nil {
		return nil, err
	}
	if s.Method != MethodPasswordTOTP {
		return nil, fail(CodeReauth, "new backup codes need a session started with a one-time code")
	}
	gen, err := f.factors.TOTP(ctx, s.AccountID)
	if isNotFound(err) || err == nil && !gen.Confirmed {
		return nil, fail(CodeTOTPNotEnrolled, "the account has no one-time password generator")
	}
	if err != nil {
		return nil, unavailable(err)
	}
	codes, err := f.issueBackupCodes(ctx, s.AccountID)
	if err != nil {
		return nil, err
	}
	if err := f.emit(ctx, event.Event{Code: event.BackupCodesIssued, AccountID: s.AccountID, SessionID: s.ID, Notify: true, NotifyLogins: f.logins(ctx, s.AccountID)}); err != nil {
		return nil, err
	}
	return codes, nil
}

// logins zwraca login konta jako adres do powiadomienia; przy błędzie magazynu lista jest pusta.
func (f *Flow) logins(ctx context.Context, accountID string) []string {
	acc, err := f.accounts.Account(ctx, accountID)
	if err != nil {
		return nil
	}
	return []string{acc.Login}
}

// DisableTOTP removes the generator and the backup codes of the account of the session; the account then signs
// in with the password alone. It fails with [CodeReauth] when the user did not authenticate recently. Offer the
// user to end their other sessions afterwards ([session.Manager.EndOthers]).
func (f *Flow) DisableTOTP(ctx context.Context, s *session.Session) error {
	if err := f.recent(s); err != nil {
		return err
	}
	if f.second {
		return fail(CodeNotAllowed, "the application requires a second factor")
	}
	if err := f.removeTOTP(ctx, s.AccountID); err != nil {
		return err
	}
	return f.emit(ctx, event.Event{Code: event.TOTPDisabled, AccountID: s.AccountID, SessionID: s.ID, Notify: true, NotifyLogins: f.logins(ctx, s.AccountID)})
}

// RemoveTOTP removes the generator and the backup codes of an account and clears their counters of failed
// attempts. It is the operation of an administrator for a user who lost the device; the application must check
// who calls it and should end the sessions of the account ([session.Manager.EndAccount]). actor identifies the
// administrator in the event.
func (f *Flow) RemoveTOTP(ctx context.Context, actor, accountID string) error {
	if err := f.removeTOTP(ctx, accountID); err != nil {
		return err
	}
	return f.emit(ctx, event.Event{Code: event.TOTPRemoved, AccountID: accountID, Actor: actor, Notify: true, NotifyLogins: f.logins(ctx, accountID)})
}

func (f *Flow) removeTOTP(ctx context.Context, accountID string) error {
	if f.factors == nil {
		return fail(CodeInvalid, "the application has no store for second factors")
	}
	if err := f.factors.DeleteTOTP(ctx, accountID); err != nil {
		return unavailable(err)
	}
	if err := f.factors.ReplaceBackupCodes(ctx, accountID, nil); err != nil && !isNotFound(err) {
		return unavailable(err)
	}
	for _, factor := range []string{FactorTOTP, FactorBackup} {
		if err := f.limiter.Reset(ctx, factor, accountID); err != nil {
			return unavailable(err)
		}
	}
	return nil
}

// SecondFactor describes the second factor of an account.
type SecondFactor struct {
	// Enabled says that the account has a confirmed one-time password generator.
	Enabled bool
	// Pending says that a generator was made but not confirmed yet.
	Pending bool
	// BackupCodes is how many backup codes are left.
	BackupCodes int
}

// SecondFactorOf returns the state of the second factor of an account.
func (f *Flow) SecondFactorOf(ctx context.Context, accountID string) (SecondFactor, error) {
	if f.factors == nil {
		return SecondFactor{}, nil
	}
	var out SecondFactor
	gen, err := f.factors.TOTP(ctx, accountID)
	if err != nil && !isNotFound(err) {
		return out, unavailable(err)
	}
	if err == nil {
		out.Enabled, out.Pending = gen.Confirmed, !gen.Confirmed
	}
	if out.BackupCodes, err = f.factors.CountBackupCodes(ctx, accountID); err != nil {
		return out, unavailable(err)
	}
	return out, nil
}
