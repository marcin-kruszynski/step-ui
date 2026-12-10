package step

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

var ansiColor = regexp.MustCompile("\x1b\\[[0-9;]*m")
var maxValidity = regexp.MustCompile(`authorized maximum certificate duration of ([0-9.hmsµ]+[smh])`)

type ValidityError struct {
	Days    int
	Maximum string
}

// FormatValidity uses the same units as the form and keeps CA backdating visible.
func FormatValidity(d time.Duration) string {
	var parts []string
	for _, unit := range []struct {
		size time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}} {
		n := d / unit.size
		if n == 0 {
			continue
		}
		name := unit.name
		if n != 1 {
			name += "s"
		}
		parts = append(parts, fmt.Sprintf("%d %s", n, name))
		d %= unit.size
	}
	if d > 0 || len(parts) == 0 {
		parts = append(parts, d.String())
	}
	return strings.Join(parts, " ")
}

func (e *ValidityError) Error() string {
	maximum := e.Maximum
	if d, err := time.ParseDuration(maximum); err == nil {
		maximum = FormatValidity(d)
	}
	return fmt.Sprintf("The CA rejected the requested validity (%d days). Its maximum including backdating is %s. Choose CA default or a shorter validity period.", e.Days, maximum)
}

func signingError(output []byte, err error, days int) error {
	message := strings.TrimSpace(ansiColor.ReplaceAllString(string(output), ""))
	if match := maxValidity.FindStringSubmatch(message); len(match) > 0 && days > 0 {
		return &ValidityError{days, match[1]}
	}
	return fmt.Errorf("step command failed: %s: %w", message, err)
}
