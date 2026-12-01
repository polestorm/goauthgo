package password

import (
	"strings"
	"unicode/utf8"
)

// Limits of the password length.
const (
	// MinLength is the least number of characters of a password that is the only authentication factor
	// (NIST SP 800-63B-4, section 3.1.1.2). A character is one Unicode code point.
	MinLength = 15
	// MinLengthMultiFactor is the least number of characters of a password that is used together with a second
	// factor.
	MinLengthMultiFactor = 8
	// MaxLength is the greatest length in bytes of a password that can be set. It leaves room for 256 characters
	// of any script; a longer password is refused, never truncated.
	MaxLength = 1024
)

// Policy decides whether a new password may be set. The zero value is the default policy: the minimum lengths
// [MinLength] and [MinLengthMultiFactor], the embedded list of common passwords, no context-specific words and no
// set of breached passwords. There are no rules about the kinds of characters.
type Policy struct {
	// MinLength raises the minimum length of a password that is the only factor. Values below [MinLength] are
	// ignored.
	MinLength int
	// MinLengthMultiFactor raises the minimum length of a password used with a second factor. Values below
	// [MinLengthMultiFactor] are ignored.
	MinLengthMultiFactor int
	// Words are context-specific words that must not be used as a password: names of the organisation, the
	// product, the service. The whole password is compared with each word, ignoring letter case.
	Words []string
	// Common replaces the embedded list of common passwords when it is not nil. It reports whether the password
	// is too common to be allowed. To extend the embedded list, call [IsCommon] from it.
	Common func(password string) bool
	// Breached reports whether the password is in a set of breached passwords the application has. Nil means
	// there is no such set. The function must not send the password anywhere.
	Breached func(password string) bool
}

// Subject describes the account a password is being set for.
type Subject struct {
	// MultiFactor says that the account signs in with a second factor, which allows the shorter minimum length.
	MultiFactor bool
	// Words are words of this account that must not be used as its password, such as the login name and the
	// e-mail address.
	Words []string
}

// Check reports whether the password may be set for the subject. It returns nil when it may, and otherwise an
// [*Error] whose code names the reason: [CodeTooLong], [CodeTooShort], [CodeContext], [CodeCommon] or
// [CodeBreached]. Show the reason to the user together with guidance on choosing a strong password.
//
// Check judges the string it is given. An application that normalizes passwords before hashing passes the
// normalized password.
func (p *Policy) Check(password string, s Subject) error {
	if len(password) > MaxLength {
		return fail(CodeTooLong, "the password is longer than 1024 bytes")
	}
	least := max(MinLength, p.MinLength)
	if s.MultiFactor {
		least = max(MinLengthMultiFactor, p.MinLengthMultiFactor)
	}
	if utf8.RuneCountInString(password) < least {
		return fail(CodeTooShort, "the password is shorter than the minimum length")
	}
	for _, words := range [][]string{p.Words, s.Words} {
		for _, w := range words {
			if w != "" && strings.EqualFold(password, w) {
				return fail(CodeContext, "the password is a word connected with the service or the account")
			}
		}
	}
	common := IsCommon
	if p.Common != nil {
		common = p.Common
	}
	if common(password) {
		return fail(CodeCommon, "the password is on the list of common passwords")
	}
	if p.Breached != nil && p.Breached(password) {
		return fail(CodeBreached, "the password is in a set of breached passwords")
	}
	return nil
}
