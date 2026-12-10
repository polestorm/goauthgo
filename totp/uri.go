package totp

import (
	"encoding/base32"
	"net/url"
	"strconv"
	"strings"
)

// Key is everything an authenticator application needs to show the codes of an account.
type Key struct {
	// Issuer is the name of the service, shown by the application. It must not contain a colon.
	Issuer string
	// Account is the name of the account at the service, usually the login. It must not contain a colon.
	Account string
	// Secret is the shared secret.
	Secret []byte
	// Params are the parameters of the codes.
	Params Params
}

var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// EncodeSecret returns the secret in Base32 without padding, the form in which a user types it into an
// authenticator application that cannot scan a QR code.
func EncodeSecret(secret []byte) string {
	return secretEncoding.EncodeToString(secret)
}

// URI returns the otpauth:// address of the key (Key Uri Format), to be shown to the user as a QR code:
//
//	otpauth://totp/Example:jan%40example.org?secret=...&issuer=Example&algorithm=SHA1&digits=6&period=30
//
// It returns an empty string when the key is not usable: no account name, a colon in a name, a name longer than
// [MaxNameLength], no secret, a secret longer than [MaxSecretLength] or parameters outside their bounds. The
// address contains the secret; show it once, over HTTPS, and do not log it.
func (k Key) URI() string {
	p, ok := k.Params.Normalized()
	if !ok || !k.sized() || strings.Contains(k.Issuer, ":") || strings.Contains(k.Account, ":") {
		return ""
	}
	label := url.PathEscape(k.Account)
	q := "secret=" + EncodeSecret(k.Secret)
	if k.Issuer != "" {
		label = url.PathEscape(k.Issuer) + ":" + label
		q += "&issuer=" + url.QueryEscape(k.Issuer)
	}
	return "otpauth://totp/" + label + "?" + q + "&algorithm=" + string(p.Algorithm) +
		"&digits=" + strconv.Itoa(p.Digits) + "&period=" + strconv.Itoa(p.Period)
}

func invalid(message string) (Key, error) {
	return Key{}, &Error{Code: CodeURIInvalid, Message: message}
}

// Bounds of a key that [Key.URI] writes and [ParseURI] reads.
const (
	// MaxNameLength is the greatest length of the issuer and of the account name, in bytes.
	MaxNameLength = 255
	// MaxSecretLength is the greatest length of the secret, in bytes.
	MaxSecretLength = 128
)

// maxURI ogranicza długość czytanego adresu. Najdłuższy adres, jaki pisze URI, jest krótszy: nazwa wystawcy
// występuje dwa razy, a każdy bajt nazwy zajmuje po zakodowaniu najwyżej trzy znaki (3 × 3 × 255 = 2295), sekret
// 128 bajtów to 205 znaków Base32, reszta to mniej niż 100 znaków. TestURIBounds pilnuje tego rachunku.
const maxURI = 4096

// sized mówi, czy nazwy i sekret mieszczą się w granicach.
func (k Key) sized() bool {
	return k.Account != "" && len(k.Account) <= MaxNameLength && len(k.Issuer) <= MaxNameLength &&
		len(k.Secret) > 0 && len(k.Secret) <= MaxSecretLength
}

// ParseURI reads an otpauth:// address of a TOTP key. It accepts what [Key.URI] writes and the common
// variations: parameters in any order, a missing issuer, algorithm, digits or period (the defaults apply), a
// secret in lower case or with padding. It refuses HOTP keys, unknown algorithms, parameters outside their
// bounds, names longer than [MaxNameLength], a secret longer than [MaxSecretLength], repeated parameters and an
// issuer parameter that contradicts the label. The error is an [*Error] with
// [CodeURIInvalid].
func ParseURI(s string) (Key, error) {
	if len(s) > maxURI {
		return invalid("the address is too long")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return invalid("the address is not an otpauth://totp/ address")
	}
	label := strings.TrimPrefix(u.Path, "/")
	var k Key
	if issuer, account, found := strings.Cut(label, ":"); found {
		k.Issuer, k.Account = issuer, strings.TrimLeft(account, " ")
	} else {
		k.Account = strings.TrimLeft(label, " ")
	}
	if k.Account == "" || strings.Contains(k.Account, ":") {
		return invalid("the label of the address is not issuer:account")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return invalid("the parameters of the address are malformed")
	}
	for name, values := range q {
		if len(values) != 1 {
			return invalid("a parameter of the address is repeated")
		}
		v := values[0]
		switch name {
		case "secret":
			v = strings.ToUpper(strings.TrimRight(v, "="))
			if v == "" || strings.Trim(v, base32Alphabet) != "" {
				return invalid("the secret is not Base32")
			}
			if k.Secret, err = secretEncoding.DecodeString(v); err != nil || len(k.Secret) == 0 {
				return invalid("the secret is not Base32")
			}
		case "issuer":
			if strings.Contains(v, ":") || k.Issuer != "" && v != k.Issuer {
				return invalid("the issuer parameter contradicts the label")
			}
			k.Issuer = v
		case "algorithm":
			k.Params.Algorithm = Algorithm(strings.ToUpper(v))
		case "digits":
			if k.Params.Digits, err = strconv.Atoi(v); err != nil || k.Params.Digits == 0 {
				return invalid("the number of digits is not usable")
			}
		case "period":
			if k.Params.Period, err = strconv.Atoi(v); err != nil || k.Params.Period == 0 {
				return invalid("the period is not usable")
			}
		}
	}
	var ok bool
	if k.Params, ok = k.Params.Normalized(); !ok || len(k.Secret) == 0 {
		return invalid("the secret is missing or a parameter is outside its bounds")
	}
	if !k.sized() {
		return invalid("a name or the secret is too long")
	}
	return k, nil
}
