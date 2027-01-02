package main

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/andrewrong/privguard/internal/review"
)

// reviewConfig is the table [review] of config.toml.
type reviewConfig struct {
	Command        []string `toml:"command"` // the program and its arguments, no shell
	TimeoutSeconds *int64   `toml:"timeout_seconds"`
	MaxPromptBytes *int64   `toml:"max_prompt_bytes"`
	MaxCalls       *int64   `toml:"max_calls"`
	ContextLines   *int64   `toml:"context_lines"`
}

// maxContextLines is the most context_lines may say.
const maxContextLines = 20

func (c reviewConfig) timeout() time.Duration {
	return time.Duration(valueOr(c.TimeoutSeconds, 300)) * time.Second
}

func (c reviewConfig) maxPromptBytes() int {
	return int(valueOr(c.MaxPromptBytes, review.DefaultMaxPromptBytes))
}

func (c reviewConfig) maxCalls() int { return int(valueOr(c.MaxCalls, 10)) }

func (c reviewConfig) contextLines() int { return int(valueOr(c.ContextLines, 3)) }

func valueOr(set *int64, fallback int64) int64 {
	if set == nil {
		return fallback
	}
	return *set
}

// check reports what makes the table unusable. A missing command is not judged
// here: only review needs it.
func (c reviewConfig) check() error {
	usable := func(n *int64, most int64) bool { return n == nil || *n > 0 && *n <= most }
	switch {
	case len(c.Command) > 0 && c.Command[0] == "":
		return errors.New("config.toml: the command of [review] names no program")
	case !usable(c.TimeoutSeconds, int64(math.MaxInt64/time.Second)):
		return errors.New("config.toml: [review] has a timeout_seconds that is not a usable positive number")
	case !usable(c.MaxPromptBytes, math.MaxInt32):
		return errors.New("config.toml: [review] has a max_prompt_bytes that is not a usable positive number")
	case !usable(c.MaxCalls, math.MaxInt32):
		return errors.New("config.toml: [review] has a max_calls that is not a usable positive number")
	case c.ContextLines != nil && (*c.ContextLines < 0 || *c.ContextLines > maxContextLines):
		return fmt.Errorf("config.toml: [review] has a context_lines that is not from 0 to %d", maxContextLines)
	}
	return nil
}

// namesState is the reason why the repository has no review state of its own,
// or nil.
func (s settings) namesState() error {
	switch {
	case s.Name == "":
		return errors.New("no [[repo]] of config.toml names this repository")
	case s.sharedName: // both would use one state file
		return errors.New("config.toml has two [[repo]] with the same name")
	}
	return nil
}

// mayReview is the reason why content of the repository must not be given to
// the command of [review], or nil.
func (s settings) mayReview() error {
	if err := s.namesState(); err != nil {
		return err
	}
	switch {
	case s.Visibility == private && (s.Review == nil || !*s.Review):
		return errors.New("the repository is private and its [[repo]] does not say review = true")
	case s.Review != nil && !*s.Review:
		return errors.New("the [[repo]] says review = false")
	case len(s.review.Command) == 0:
		return errors.New("config.toml has no command in [review]")
	}
	return nil
}
