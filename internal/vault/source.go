package vault

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

const (
	defaultTimeout = 120 * time.Second
	// maxTimeout is the longest timeout_seconds a time.Duration holds.
	maxTimeout = int64(math.MaxInt64 / time.Second)

	day               = 24 * time.Hour
	defaultMaxAgeDays = 30
)

// Source is one [[vault]] of config.toml: the vault's name and the command
// that prints its values.
type Source struct {
	Name           string   `toml:"name"`
	Command        []string `toml:"command"` // the program and its arguments, no shell
	TimeoutSeconds *int64   `toml:"timeout_seconds"`
	MaxAgeDays     *int64   `toml:"max_age_days"`
}

// Timeout is how long the command may run.
func (s Source) Timeout() time.Duration {
	if s.TimeoutSeconds == nil {
		return defaultTimeout
	}
	return time.Duration(*s.TimeoutSeconds) * time.Second
}

// MaxAge is how old the last refresh may be: max_age_days, or its default.
func (s Source) MaxAge() time.Duration {
	days := int64(defaultMaxAgeDays)
	if s.MaxAgeDays != nil {
		days = min(*s.MaxAgeDays, int64(math.MaxInt64/day))
	}
	return time.Duration(days) * day
}

// Stale reports whether the last refresh was longer before now than the source
// allows.
func (s Source) Stale(refreshed, now time.Time) bool {
	return now.Sub(refreshed) > s.MaxAge()
}

// CheckSources reports the first source that is not usable.
func CheckSources(sources []Source) error {
	for i, s := range sources {
		var wrong string
		switch {
		case !nameRE.MatchString(s.Name):
			wrong = "needs a name (no path separators)"
		// Case is ignored: some file systems give both names one file.
		case slices.ContainsFunc(sources[:i], func(o Source) bool { return strings.EqualFold(o.Name, s.Name) }):
			wrong = "has a name that is there twice"
		case len(s.Command) == 0 || s.Command[0] == "":
			wrong = "needs a command: the program and its arguments"
		case s.TimeoutSeconds != nil && (*s.TimeoutSeconds <= 0 || *s.TimeoutSeconds > maxTimeout):
			wrong = "has a timeout_seconds that is not a usable positive number"
		case s.MaxAgeDays != nil && *s.MaxAgeDays <= 0:
			wrong = "has a max_age_days that is not positive"
		default:
			continue
		}
		return fmt.Errorf("config.toml: vault %d %s", i+1, wrong)
	}
	return nil
}
