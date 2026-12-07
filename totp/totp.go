// Package totp computes and checks one-time passwords: HOTP (RFC 4226) and TOTP (RFC 6238), the codes that
// authenticator applications show, and builds and reads the otpauth:// address by which such an application is
// set up.
//
// The package only computes. Whether an account has a secret, which code was accepted last (a code must be
// accepted only once) and how many wrong codes were tried belong to the packages store, flow and throttle.
//
// # Parameters
//
// The defaults, HMAC-SHA-1, 6 digits and a period of 30 seconds, are what every authenticator application
// supports. SHA-256, SHA-512 and 8 digits are available, but several applications ignore them and show codes
// for the defaults, so check the applications of your users before changing them. HMAC-SHA-1 is not weakened by
// the collision attacks on SHA-1.
//
// # Window
//
// [Check] compares a code with the code of the current period and of the given number of periods before and
// after it. One period each way allows for the delay between reading and sending a code and for a clock that is
// a little off (RFC 6238, section 5.2, recommends at most one period). With it a code is accepted for up to 90
// seconds after its period began. A window of 0 accepts only the code of the current period.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"time"
)

// Code is the stable identifier of an error of this package.
type Code string

// The codes of all errors this package returns.
const (
	// CodeURIInvalid: the string is not an otpauth:// address of a TOTP key that this package can use.
	CodeURIInvalid Code = "totp-uri-invalid"
)

// Error is the error type of this package.
type Error struct {
	// Code is the stable reason.
	Code Code
	// Message is a short English description. It never contains the address or the secret.
	Message string
}

// Error returns the message with the code.
func (e *Error) Error() string {
	return "totp: " + e.Message + " [" + string(e.Code) + "]"
}

// Algorithm names the hash function of the HMAC.
type Algorithm string

// The algorithms of RFC 6238.
const (
	SHA1   Algorithm = "SHA1"
	SHA256 Algorithm = "SHA256"
	SHA512 Algorithm = "SHA512"
)

// Params are the parameters of a key. The zero value means the defaults.
type Params struct {
	// Algorithm is the hash function. Empty means [SHA1].
	Algorithm Algorithm
	// Digits is the length of a code, 6 or 8. Zero means 6.
	Digits int
	// Period is the number of seconds one code is shown, from 15 to 120. Zero means 30.
	Period int
}

// Normalized returns p with the defaults filled in, and whether the parameters are usable.
func (p Params) Normalized() (Params, bool) {
	if p.Algorithm == "" {
		p.Algorithm = SHA1
	}
	if p.Digits == 0 {
		p.Digits = 6
	}
	if p.Period == 0 {
		p.Period = 30
	}
	ok := (p.Algorithm == SHA1 || p.Algorithm == SHA256 || p.Algorithm == SHA512) &&
		(p.Digits == 6 || p.Digits == 8) && p.Period >= 15 && p.Period <= 120
	return p, ok
}

// SecretLength is the length in bytes of a secret made by [NewSecret]: 160 bits, the length RFC 4226 recommends.
const SecretLength = 20

// MaxWindow is the greatest window [Check] accepts.
const MaxWindow = 2

// NewSecret returns a new random secret from crypto/rand.
func NewSecret() []byte {
	s := make([]byte, SecretLength)
	rand.Read(s) // never fails: crypto/rand aborts the program when the system has no randomness
	return s
}

func newHash(a Algorithm) func() hash.Hash {
	switch a {
	case SHA256:
		return sha256.New
	case SHA512:
		return sha512.New
	}
	return sha1.New
}

var pow10 = [...]uint32{6: 1_000_000, 8: 100_000_000}

// HOTP returns the code of the counter (RFC 4226, section 5.3), or an empty string when the parameters are not
// usable.
func HOTP(secret []byte, counter uint64, p Params) string {
	p, ok := p.Normalized()
	if !ok {
		return ""
	}
	mac := hmac.New(newHash(p.Algorithm), secret)
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], counter)
	mac.Write(c[:])
	sum := mac.Sum(nil)
	// obcięcie dynamiczne: cztery bajty od pozycji wskazanej przez dolne cztery bity ostatniego bajtu, bez
	// najwyższego bitu
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	v %= pow10[p.Digits]
	out := make([]byte, p.Digits)
	for i := p.Digits - 1; i >= 0; i-- {
		out[i] = byte('0' + v%10)
		v /= 10
	}
	return string(out)
}

// Step returns the number of the period that contains t: the Unix time divided by the period (RFC 6238,
// section 4.2, with T0 = 0). Times before 1970 give 0.
func Step(t time.Time, p Params) int64 {
	p, ok := p.Normalized()
	if !ok || t.Unix() < 0 {
		return 0
	}
	return t.Unix() / int64(p.Period)
}

// At returns the code shown at the time t, or an empty string when the parameters are not usable.
func At(secret []byte, t time.Time, p Params) string {
	return HOTP(secret, uint64(Step(t, p)), p)
}

// Check reports whether code is the code of the period that contains t or of one of the window periods before
// or after it, and returns the number of the period that matched. The caller must remember that number and
// refuse any later code whose period is not greater: a code is accepted only once. Check compares every
// candidate in constant time. It returns false for parameters that are not usable, a window outside 0 to
// [MaxWindow] and a code of the wrong length.
func Check(secret []byte, code string, t time.Time, p Params, window int) (step int64, ok bool) {
	p, valid := p.Normalized()
	if !valid || window < 0 || window > MaxWindow || len(code) != p.Digits || len(secret) == 0 {
		return 0, false
	}
	now := Step(t, p)
	found := int64(-1)
	for s := now - int64(window); s <= now+int64(window); s++ {
		if s < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(HOTP(secret, uint64(s), p)), []byte(code)) == 1 && found < 0 {
			found = s
		}
	}
	if found < 0 {
		return 0, false
	}
	return found, true
}
