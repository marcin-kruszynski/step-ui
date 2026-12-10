package step

import (
	"errors"
	"strings"
	"testing"
)

func TestDurationRefusal(t *testing.T) {
	err := signingError([]byte("\x1b[32mCA:\x1b[0m https://test\nThe request was forbidden by the certificate authority: requested duration of 8760h1m0s is more than the authorized maximum certificate duration of 24h1m0s.\nRe-run with STEPDEBUG=1 for more info."), errors.New("exit status 1"), 365)
	var policy *ValidityError
	if !errors.As(err, &policy) || policy.Maximum != "24h1m0s" || !strings.Contains(err.Error(), "365 days") || !strings.Contains(err.Error(), "1 day 1 minute") || strings.Contains(err.Error(), "STEPDEBUG") {
		t.Fatal(err)
	}
}
