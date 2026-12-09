package flow

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/throttle"
	"github.com/polestorm/goauthgo/totp"
)

// recording zapamiętuje, co biblioteka przekazała magazynowi drugiego składnika.
type recording struct {
	store.Factors
	secrets [][]byte
	hashes  []store.CodeHash
}

func (r *recording) PutTOTP(ctx context.Context, t store.TOTP) error {
	r.secrets = append(r.secrets, bytes.Clone(t.Secret))
	return r.Factors.PutTOTP(ctx, t)
}

func (r *recording) ReplaceBackupCodes(ctx context.Context, id string, codes []store.CodeHash) error {
	r.hashes = append(r.hashes, codes...)
	return r.Factors.ReplaceBackupCodes(ctx, id, codes)
}

type totpFixture struct {
	*fixture
	rec *recording
}

func setupTOTP(t testing.TB, tc throttle.Config, change func(*Config)) *totpFixture {
	x := &totpFixture{}
	x.fixture = setup(t, testParams, tc, func(c *Config) {
		x.rec = &recording{Factors: c.Accounts.(accounts).Accounts.(store.Factors)}
		c.Factors, c.Issuer = x.rec, "Example Quality System"
		if change != nil {
			change(c)
		}
	})
	return x
}

// signIn loguje i zwraca sesję oraz jej ciasteczko.
func (x *totpFixture) signIn(code string) (*session.Session, *http.Cookie, error) {
	r := httptest.NewRequest("POST", "https://app.example.org/login", nil)
	r.RemoteAddr = "192.0.2.7:51234"
	w := httptest.NewRecorder()
	s, err := x.f.Login(ctx, w, r, Credentials{Login: goodLogin, Password: goodPassword, Code: code})
	if err != nil {
		if len(w.Result().Cookies()) != 0 {
			x.t.Errorf("a refused sign-in set a cookie: %v", err)
		}
		return nil, nil, err
	}
	return s, w.Result().Cookies()[0], nil
}

// enable zapisuje i potwierdza generator konta; zwraca jego sekret i kody zapasowe.
func (x *totpFixture) enable() (secret []byte, backup []string) {
	x.t.Helper()
	s, cookie, err := x.signIn("")
	if err != nil {
		x.t.Fatal(err)
	}
	e, err := x.f.EnrollTOTP(ctx, s)
	if err != nil {
		x.t.Fatal(err)
	}
	key, err := totp.ParseURI(e.URI)
	if err != nil {
		x.t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "https://app.example.org/account/totp", nil)
	r.AddCookie(cookie)
	backup, err = x.f.ConfirmTOTP(ctx, httptest.NewRecorder(), r, s, totp.At(key.Secret, x.now, totp.Params{}))
	if err != nil {
		x.t.Fatal(err)
	}
	x.now = x.now.Add(30 * time.Second) // następny okres: kod potwierdzenia jest już zużyty
	return key.Secret, backup
}

func (x *totpFixture) code(secret []byte, offset time.Duration) string {
	return totp.At(secret, x.now.Add(offset), totp.Params{})
}

// Zapis generatora: sekret 160 bitów i adres otpauth:// dla aplikacji; generator obowiązuje dopiero po
// potwierdzeniu poprawnym kodem i wymaga niedawnego uwierzytelnienia; po potwierdzeniu sesja dostaje nowy token
// i sposób „password+totp”.
// REQ: MFA-005 MFA-002
func TestEnrollAndConfirm(t *testing.T) {
	x := setupTOTP(t, throttle.Config{}, nil)
	s, cookie, err := x.signIn("")
	if err != nil || s.Method != MethodPassword {
		t.Fatalf("%+v, %v", s, err)
	}
	e, err := x.f.EnrollTOTP(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	key, err := totp.ParseURI(e.URI)
	if err != nil || len(key.Secret) != 20 || key.Issuer != "Example Quality System" || key.Account != goodLogin || e.Secret != totp.EncodeSecret(key.Secret) {
		t.Fatalf("enrollment %+v: key %+v, %v", e, key, err)
	}
	if sf, _ := x.f.SecondFactorOf(ctx, "account-1"); sf.Enabled || !sf.Pending || sf.BackupCodes != 0 {
		t.Errorf("before confirmation: %+v", sf)
	}
	// niepotwierdzony generator nie obowiązuje: logowanie bez kodu działa, a kod nie jest sprawdzany
	if s2, _, err := x.signIn(""); err != nil || s2.Method != MethodPassword {
		t.Errorf("sign-in before confirmation: %v", err)
	}
	post := func() (*httptest.ResponseRecorder, *http.Request) {
		r := httptest.NewRequest("POST", "https://app.example.org/account/totp", nil)
		r.AddCookie(cookie)
		return httptest.NewRecorder(), r
	}
	w, r := post()
	if codes, err := x.f.ConfirmTOTP(ctx, w, r, s, "000000"); codes != nil || codeOf(err) != CodeCodeFailed || len(w.Result().Cookies()) != 0 {
		t.Errorf("confirmation with a wrong code: %v, %v", codes, err)
	}
	if sf, _ := x.f.SecondFactorOf(ctx, "account-1"); sf.Enabled {
		t.Error("a wrong code confirmed the generator")
	}
	get := httptest.NewRequest("GET", "https://app.example.org/account/totp", nil)
	if _, err := x.f.ConfirmTOTP(ctx, httptest.NewRecorder(), get, s, x.code(key.Secret, 0)); codeOf(err) != CodeMethod {
		t.Errorf("confirmation with GET: %v", err)
	}
	w, r = post()
	codes, err := x.f.ConfirmTOTP(ctx, w, r, s, " "+x.code(key.Secret, 0)[:3]+" "+x.code(key.Secret, 0)[3:])
	if err != nil || len(codes) != BackupCodes {
		t.Fatalf("confirmation: %v, %v", codes, err)
	}
	renewed := w.Result().Cookies()
	if len(renewed) != 1 || renewed[0].Value == cookie.Value {
		t.Fatalf("the session token was not replaced: %v", renewed)
	}
	methods := map[string]int{}
	list, _ := x.mem.AccountSessions(ctx, "account-1")
	for _, n := range list {
		methods[n.Method]++
	}
	// sesja potwierdzająca ma teraz sposób z kodem; druga sesja konta (logowanie w trakcie zapisu) zostaje
	if len(list) != 2 || methods[MethodPasswordTOTP] != 1 || methods[MethodPassword] != 1 {
		t.Errorf("sessions after confirmation: %v", methods)
	}
	if sf, _ := x.f.SecondFactorOf(ctx, "account-1"); !sf.Enabled || sf.Pending || sf.BackupCodes != BackupCodes {
		t.Errorf("after confirmation: %+v", sf)
	}
	// drugi zapis i drugie potwierdzenie są odrzucane
	if _, err := x.f.EnrollTOTP(ctx, s); codeOf(err) != CodeTOTPEnabled {
		t.Errorf("EnrollTOTP with a confirmed generator: %v", err)
	}
	w, r = post()
	if _, err := x.f.ConfirmTOTP(ctx, w, r, s, x.code(key.Secret, 30*time.Second)); codeOf(err) != CodeTOTPEnabled {
		t.Errorf("ConfirmTOTP twice: %v", err)
	}

	// operacje wymagają niedawnego uwierzytelnienia: po 10 minutach i sekundzie odmowa
	y := setupTOTP(t, throttle.Config{}, nil)
	s, cookie, _ = y.signIn("")
	y.now = y.now.Add(DefaultFreshFor)
	if _, err := y.f.EnrollTOTP(ctx, s); err != nil {
		t.Errorf("EnrollTOTP exactly at the limit: %v", err)
	}
	y.now = y.now.Add(time.Second)
	if _, err := y.f.EnrollTOTP(ctx, s); codeOf(err) != CodeReauth {
		t.Errorf("EnrollTOTP in an old session: %v", err)
	}
	r = httptest.NewRequest("POST", "https://app.example.org/account/totp", nil)
	r.AddCookie(cookie)
	if _, err := y.f.ConfirmTOTP(ctx, httptest.NewRecorder(), r, s, "123456"); codeOf(err) != CodeReauth {
		t.Errorf("ConfirmTOTP in an old session: %v", err)
	}
	if _, err := y.f.EnrollTOTP(ctx, nil); codeOf(err) != CodeReauth {
		t.Errorf("EnrollTOTP without a session: %v", err)
	}
	// konto bez zapisanego generatora nie ma czego potwierdzać
	z := setupTOTP(t, throttle.Config{}, nil)
	s, cookie, _ = z.signIn("")
	r = httptest.NewRequest("POST", "https://app.example.org/account/totp", nil)
	r.AddCookie(cookie)
	if _, err := z.f.ConfirmTOTP(ctx, httptest.NewRecorder(), r, s, "123456"); codeOf(err) != CodeTOTPNotEnrolled {
		t.Errorf("ConfirmTOTP without an enrollment: %v", err)
	}
}

// Logowanie na konto z generatorem wymaga hasła i kodu; sesja powstaje dopiero po obu. Kod jest sprawdzany
// w oknie ±1 okres względem zegara serwera i przyjmowany najwyżej raz (RFC 6238 pkt 5.2, ASVS V6.5.1, V6.5.8).
// REQ: MFA-009 MFA-003 MFA-004
func TestLoginWithTOTP(t *testing.T) {
	x := setupTOTP(t, throttle.Config{Account: throttle.Policy{Free: 50, BaseDelay: time.Second, MaxDelay: time.Second, Limit: 100}}, nil)
	secret, _ := x.enable()
	sessions := func() int {
		list, _ := x.mem.AccountSessions(ctx, "account-1")
		return len(list)
	}
	before := sessions()

	if _, _, err := x.signIn(""); codeOf(err) != CodeSecondFactor {
		t.Fatalf("sign-in without a code: %v", err)
	}
	if _, _, err := x.signIn("000000"); codeOf(err) != CodeCodeFailed && x.code(secret, 0) != "000000" {
		t.Fatalf("sign-in with a wrong code: %v", err)
	}
	// złe hasło z dobrym kodem: zwykła odmowa, a kod nie zostaje zużyty
	r := httptest.NewRequest("POST", "https://app.example.org/login", nil)
	if _, err := x.f.Login(ctx, httptest.NewRecorder(), r, Credentials{Login: goodLogin, Password: "kq zielony autobus 2026", Code: x.code(secret, 0)}); codeOf(err) != CodeFailed {
		t.Fatalf("a wrong password with the right code: %v", err)
	}
	if sessions() != before {
		t.Fatal("a refused sign-in started a session")
	}
	s, _, err := x.signIn(x.code(secret, 0))
	if err != nil || s.Method != MethodPasswordTOTP || sessions() != before+1 {
		t.Fatalf("sign-in with the password and the code: %+v, %v", s, err)
	}
	// ten sam kod drugi raz: odmowa
	if _, _, err := x.signIn(x.code(secret, 0)); codeOf(err) != CodeCodeFailed {
		t.Errorf("the same code again: %v", err)
	}
	// kod poprzedniego okresu mieści się w oknie, ale jest starszy niż ostatnio przyjęty: odmowa
	if _, _, err := x.signIn(x.code(secret, -30*time.Second)); codeOf(err) != CodeCodeFailed {
		t.Errorf("an earlier code after a later one was accepted: %v", err)
	}
	// kod następnego okresu (zegar telefonu spieszy o pół minuty) jest przyjmowany, a potem kod bieżącego już nie
	x.now = x.now.Add(30 * time.Second)
	if _, _, err := x.signIn(x.code(secret, 30*time.Second)); err != nil {
		t.Errorf("the code of the next period: %v", err)
	}
	if _, _, err := x.signIn(x.code(secret, 0)); codeOf(err) != CodeCodeFailed {
		t.Errorf("the code of the current period after the next one was accepted: %v", err)
	}
	// okno: kod sprzed jednego okresu przechodzi, sprzed dwóch i za dwa nie
	x.now = x.now.Add(10 * time.Minute)
	if _, _, err := x.signIn(x.code(secret, -60*time.Second)); codeOf(err) != CodeCodeFailed {
		t.Errorf("a code from two periods ago: %v", err)
	}
	if _, _, err := x.signIn(x.code(secret, 60*time.Second)); codeOf(err) != CodeCodeFailed {
		t.Errorf("a code from two periods ahead: %v", err)
	}
	if _, _, err := x.signIn(x.code(secret, -30*time.Second)); err != nil {
		t.Errorf("a code from one period ago: %v", err)
	}
	// okno zerowe w konfiguracji: tylko bieżący okres
	y := setupTOTP(t, throttle.Config{}, func(c *Config) { c.TOTPWindow = -1 })
	secret, _ = y.enable()
	if _, _, err := y.signIn(y.code(secret, -30*time.Second)); codeOf(err) != CodeCodeFailed {
		t.Errorf("window 0, the previous period: %v", err)
	}
	if _, _, err := y.signIn(y.code(secret, 0)); err != nil {
		t.Errorf("window 0, the current period: %v", err)
	}
}

var backupFormat = regexp.MustCompile(`^([A-Z2-7]{4}-){5}[A-Z2-7]{4}$`)

// Kody zapasowe: 120 losowych bitów, dziesięć na konto, w magazynie tylko skróty, każdy działa raz; nowy zestaw
// unieważnia stary i wymaga sesji z kodem jednorazowym (ASVS V6.5.1–V6.5.4, NIST pkt 3.1.2.2).
// REQ: MFA-006
func TestBackupCodes(t *testing.T) {
	x := setupTOTP(t, throttle.Config{}, nil)
	secret, codes := x.enable()
	seen := map[string]bool{}
	for _, c := range codes {
		if !backupFormat.MatchString(c) || seen[c] {
			t.Fatalf("backup code %q", c)
		}
		seen[c] = true
	}
	if len(x.rec.hashes) != BackupCodes {
		t.Fatalf("%d hashes reached the store", len(x.rec.hashes))
	}
	for _, h := range x.rec.hashes {
		for _, c := range codes {
			if bytes.Contains(h[:], []byte(c)) || bytes.Contains(h[:], []byte(cleanCode(c))[:8]) {
				t.Fatal("the store received a backup code in clear text")
			}
		}
	}
	// kod zapasowy zastępuje kod jednorazowy, także wpisany małymi literami ze spacjami
	typed := strings.ToLower(strings.ReplaceAll(codes[3], "-", " "))
	s, _, err := x.signIn(typed)
	if err != nil || s.Method != MethodPasswordBackup {
		t.Fatalf("sign-in with a backup code: %+v, %v", s, err)
	}
	if _, _, err := x.signIn(codes[3]); codeOf(err) != CodeCodeFailed {
		t.Errorf("the same backup code again: %v", err)
	}
	if sf, _ := x.f.SecondFactorOf(ctx, "account-1"); sf.BackupCodes != BackupCodes-1 {
		t.Errorf("backup codes left: %+v", sf)
	}
	for _, bad := range []string{"AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", codes[4][:24], codes[4] + "A", "not a code"} {
		if _, _, err := x.signIn(bad); codeOf(err) != CodeCodeFailed && codeOf(err) != CodeWait {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := x.limiter.Reset(ctx, FactorBackup, "account-1"); err != nil {
		t.Fatal(err)
	}
	// nowy zestaw: nie z sesji zaczętej kodem zapasowym, tylko z sesji z kodem jednorazowym
	if _, err := x.f.NewBackupCodes(ctx, s); codeOf(err) != CodeReauth {
		t.Errorf("NewBackupCodes in a session started with a backup code: %v", err)
	}
	st, _, err := x.signIn(x.code(secret, 0))
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := x.f.NewBackupCodes(ctx, st)
	if err != nil || len(fresh) != BackupCodes || seen[fresh[0]] {
		t.Fatalf("NewBackupCodes: %v, %v", fresh, err)
	}
	if _, _, err := x.signIn(codes[5]); codeOf(err) != CodeCodeFailed {
		t.Errorf("a code of the old set: %v", err)
	}
	if _, _, err := x.signIn(fresh[0]); err != nil {
		t.Errorf("a code of the new set: %v", err)
	}
	x.now = x.now.Add(DefaultFreshFor + time.Second)
	if _, err := x.f.NewBackupCodes(ctx, st); codeOf(err) != CodeReauth {
		t.Errorf("NewBackupCodes in an old session: %v", err)
	}
	// konto bez generatora nie dostaje kodów
	y := setupTOTP(t, throttle.Config{}, nil)
	sp, _, _ := y.signIn("")
	sp.Method = MethodPasswordTOTP
	if _, err := y.f.NewBackupCodes(ctx, sp); codeOf(err) != CodeTOTPNotEnrolled {
		t.Errorf("NewBackupCodes without a generator: %v", err)
	}
}

// Błędne kody jednorazowe i zapasowe są liczone osobno od hasła: po kilku rośnie czekanie, po limicie składnik
// jest zablokowany; kod zapasowy działa mimo blokady kodu jednorazowego (NIST pkt 3.1.4.2, 3.2.2).
// REQ: THR-006
func TestCodeThrottling(t *testing.T) {
	x := setupTOTP(t, throttle.Config{Account: throttle.Policy{Free: 2, BaseDelay: time.Minute, MaxDelay: time.Minute, Limit: 4}}, nil)
	secret, backup := x.enable()
	wrong := func() string {
		if c := x.code(secret, 0); c != "111111" {
			return "111111"
		}
		return "222222"
	}
	for n := 1; n <= 3; n++ {
		if _, _, err := x.signIn(wrong()); codeOf(err) != CodeCodeFailed {
			t.Fatalf("wrong code %d: %v", n, err)
		}
	}
	_, _, err := x.signIn(x.code(secret, 0))
	var e *Error
	if !errors.As(err, &e) || e.Code != CodeWait || e.Factor != FactorTOTP || e.RetryAfter != time.Minute {
		t.Fatalf("the right code during the delay: %v", err)
	}
	// hasło nie jest opóźnione: bez kodu logowanie dochodzi do pytania o kod
	if _, _, err := x.signIn(""); codeOf(err) != CodeSecondFactor {
		t.Errorf("the password while the code is delayed: %v", err)
	}
	if st, _ := x.limiter.Status(ctx, FactorPassword, goodLogin); st.Failures != 0 {
		t.Errorf("wrong codes were counted on the password: %+v", st)
	}
	x.now = x.now.Add(time.Minute)
	if _, _, err := x.signIn(wrong()); codeOf(err) != CodeCodeFailed {
		t.Fatalf("wrong code 4: %v", err)
	}
	x.now = x.now.Add(24 * time.Hour)
	_, _, err = x.signIn(x.code(secret, 0))
	if !errors.As(err, &e) || e.Code != CodeLocked || e.Factor != FactorTOTP {
		t.Fatalf("the right code after the limit: %v", err)
	}
	// kod zapasowy ma własny licznik i ratuje dostęp
	if s, _, err := x.signIn(backup[0]); err != nil || s.Method != MethodPasswordBackup {
		t.Errorf("a backup code while the one-time code is locked: %v", err)
	}
	// administrator usuwa składnik: liczniki znikają razem z nim
	if err := x.f.RemoveTOTP(ctx, "admin-1", "account-1"); err != nil {
		t.Fatal(err)
	}
	if st, _ := x.limiter.Status(ctx, FactorTOTP, "account-1"); st.Failures != 0 || st.Locked {
		t.Errorf("the counter after the removal: %+v", st)
	}
}

// Wyłączenie generatora wymaga niedawnego uwierzytelnienia; administrator może usunąć składnik konta; obie
// operacje unieważniają kody zapasowe, a konto loguje się potem samym hasłem (ASVS V6.5.6).
// REQ: MFA-007
func TestDisable(t *testing.T) {
	x := setupTOTP(t, throttle.Config{}, nil)
	secret, backup := x.enable()
	s, _, err := x.signIn(x.code(secret, 0))
	if err != nil {
		t.Fatal(err)
	}
	x.now = x.now.Add(DefaultFreshFor + time.Second)
	if err := x.f.DisableTOTP(ctx, s); codeOf(err) != CodeReauth {
		t.Fatalf("DisableTOTP in an old session: %v", err)
	}
	if sf, _ := x.f.SecondFactorOf(ctx, "account-1"); !sf.Enabled {
		t.Fatal("a refused DisableTOTP removed the generator")
	}
	s, _, err = x.signIn(x.code(secret, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := x.f.DisableTOTP(ctx, s); err != nil {
		t.Fatal(err)
	}
	if sf, _ := x.f.SecondFactorOf(ctx, "account-1"); sf.Enabled || sf.Pending || sf.BackupCodes != 0 {
		t.Errorf("after DisableTOTP: %+v", sf)
	}
	if s, _, err := x.signIn(""); err != nil || s.Method != MethodPassword {
		t.Errorf("sign-in after DisableTOTP: %v", err)
	}
	// stary kod zapasowy niczego już nie daje: konto nie pyta o kod, a po ponownym włączeniu kod nie działa
	x.enable()
	if _, _, err := x.signIn(backup[1]); codeOf(err) != CodeCodeFailed {
		t.Errorf("a backup code from before the generator was replaced: %v", err)
	}
	// administrator: bez sesji użytkownika
	if err := x.f.RemoveTOTP(ctx, "admin-1", "account-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.signIn(""); err != nil {
		t.Errorf("sign-in after the administrator removed the generator: %v", err)
	}
	if err := x.f.RemoveTOTP(ctx, "admin-1", "account-without-generator"); err != nil {
		t.Errorf("RemoveTOTP of an account without a generator: %v", err)
	}
}

// Sekret trafia do magazynu przez funkcje wywołującego, który może go zaszyfrować; biblioteka zwraca go tylko
// raz, przy zapisie (NIST pkt 3.1.4.2).
// REQ: MFA-008
func TestSealedSecret(t *testing.T) {
	xor := func(b []byte) ([]byte, error) {
		out := make([]byte, len(b))
		for i := range b {
			out[i] = b[i] ^ 0x5a
		}
		return out, nil
	}
	broken := false
	x := setupTOTP(t, throttle.Config{}, func(c *Config) {
		c.Seal = xor
		c.Open = func(b []byte) ([]byte, error) {
			if broken {
				return nil, errors.New("the key is not available")
			}
			return xor(b)
		}
	})
	secret, _ := x.enable()
	if len(x.rec.secrets) != 1 || bytes.Equal(x.rec.secrets[0], secret) {
		t.Fatalf("the store received the secret as it is: %d writes", len(x.rec.secrets))
	}
	if plain, _ := xor(x.rec.secrets[0]); !bytes.Equal(plain, secret) {
		t.Error("the stored value is not the sealed secret")
	}
	if _, _, err := x.signIn(x.code(secret, 0)); err != nil {
		t.Errorf("sign-in with a sealed secret: %v", err)
	}
	broken = true
	x.now = x.now.Add(30 * time.Second)
	if _, _, err := x.signIn(x.code(secret, 0)); codeOf(err) != CodeUnavailable {
		t.Errorf("sign-in when the secret cannot be opened: %v", err)
	}
	// bez funkcji sekret jest zapisywany tak, jak powstał; jedna funkcja bez drugiej to błąd konfiguracji
	y := setupTOTP(t, throttle.Config{}, nil)
	secret, _ = y.enable()
	if !bytes.Equal(y.rec.secrets[0], secret) {
		t.Error("without Seal the stored secret differs from the secret")
	}
	base := Config{Accounts: x.mem, Hasher: x.hasher, Limiter: x.limiter, Sessions: x.f.sessions, Factors: x.mem}
	for name, change := range map[string]func(*Config){
		"Seal without Open":          func(c *Config) { c.Seal = xor },
		"Open without Seal":          func(c *Config) { c.Open = xor },
		"a window above the maximum": func(c *Config) { c.TOTPWindow = 3 },
		"unusable parameters":        func(c *Config) { c.TOTP = totp.Params{Digits: 7} },
		"a colon in the issuer":      func(c *Config) { c.Issuer = "Example: QMS" },
		"a negative freshness":       func(c *Config) { c.FreshFor = -time.Second },
	} {
		c := base
		change(&c)
		if _, err := New(ctx, c); codeOf(err) != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	// aplikacja bez magazynu drugiego składnika: logowanie działa, operacje na składniku mówią to wprost
	z := setup(t, testParams, throttle.Config{}, nil)
	s, err, _ := z.login(goodLogin, goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.f.EnrollTOTP(ctx, s); codeOf(err) != CodeInvalid {
		t.Errorf("EnrollTOTP without a factor store: %v", err)
	}
	if err := z.f.RemoveTOTP(ctx, "admin-1", "account-1"); codeOf(err) != CodeInvalid {
		t.Errorf("RemoveTOTP without a factor store: %v", err)
	}
	if sf, err := z.f.SecondFactorOf(ctx, "account-1"); err != nil || sf.Enabled {
		t.Errorf("SecondFactorOf without a factor store: %+v, %v", sf, err)
	}
}
