package api

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxCommonNameLength is the X.509 upper bound for a common name
// (ub-common-name in RFC 5280).
const maxCommonNameLength = 64

// cleanCommonName trims a certificate common name and rejects values that
// would produce a blank or unusable certificate or that the step CLI could
// read as an option. Checking here gives the operator a clear message
// instead of a generic CA failure.
func cleanCommonName(raw string) (string, error) {
	cn := strings.TrimSpace(raw)
	if cn == "" {
		return "", errors.New("Enter a common name")
	}
	if strings.IndexFunc(cn, unicode.IsControl) >= 0 {
		return "", errors.New("A common name can't contain control characters such as line breaks or tabs")
	}
	if strings.HasPrefix(cn, "-") {
		return "", errors.New("A common name can't start with a hyphen")
	}
	if n := utf8.RuneCountInString(cn); n > maxCommonNameLength {
		return "", fmt.Errorf("A common name can be at most %d characters (this one is %d)", maxCommonNameLength, n)
	}
	return cn, nil
}
