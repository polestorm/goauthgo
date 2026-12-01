package password

import (
	_ "embed" // the list of common passwords is part of the binary: the package reads no files
	"slices"
	"strings"
	"sync"
)

// common.txt is built by tools/pwlist from a public list (see NOTICE): one password per line, lower case, sorted
// by bytes.
//
//go:embed common.txt
var commonText string

var (
	commonOnce sync.Once
	commonList []string
)

// IsCommon reports whether the password is on the embedded list of common passwords: the 10,000 most frequent
// passwords of at least 8 characters from a public list of leaked passwords. The whole password is compared, not
// its parts, and letter case is ignored.
func IsCommon(password string) bool {
	commonOnce.Do(func() {
		commonList = strings.Split(strings.TrimSuffix(commonText, "\n"), "\n")
	})
	p := strings.ToLower(password)
	_, found := slices.BinarySearch(commonList, p)
	return found
}
