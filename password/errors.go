package password

// Code is the stable identifier of an error, which the caller can translate or branch on.
type Code string

// The codes of all errors this package returns.
const (
	// CodeMismatch: the password does not match the hash.
	CodeMismatch Code = "password-mismatch"
	// CodeHashMalformed: the stored string is not a canonical PHC string.
	CodeHashMalformed Code = "hash-malformed"
	// CodeHashUnsupported: the stored string is a PHC string of a function, a version or an option this package
	// does not provide (anything but Argon2id version 19 without a key identifier and associated data).
	CodeHashUnsupported Code = "hash-unsupported"
	// CodeHashParameters: a parameter, the salt or the digest of the stored string is outside the accepted bounds.
	CodeHashParameters Code = "hash-parameters"
	// CodeParamsInvalid: the Params given to Hash or the Config given to NewHasher are outside the accepted bounds.
	CodeParamsInvalid Code = "params-invalid"
	// CodeTooShort: the new password is shorter than the minimum length.
	CodeTooShort Code = "password-too-short"
	// CodeTooLong: the password is longer than MaxLength bytes.
	CodeTooLong Code = "password-too-long"
	// CodeContext: the new password is a word connected with the service or the account.
	CodeContext Code = "password-context"
	// CodeCommon: the new password is on the list of common passwords.
	CodeCommon Code = "password-common"
	// CodeBreached: the new password is in the set of breached passwords of the application.
	CodeBreached Code = "password-breached"
	// CodeBusy: too many passwords are being hashed at the same time; nothing was hashed.
	CodeBusy Code = "hasher-busy"
)

// Error is the error type of this package.
type Error struct {
	// Code is the stable reason.
	Code Code
	// Message is a short English description. It never contains the password or the hash.
	Message string
}

// Error returns the message with the code.
func (e *Error) Error() string {
	return "password: " + e.Message + " [" + string(e.Code) + "]"
}

func fail(code Code, message string) *Error {
	return &Error{Code: code, Message: message}
}
