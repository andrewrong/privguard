package main

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/andrewrong/privguard/internal/vault"
)

// covers: A2
func TestConfigDefaultsMatchDocument(t *testing.T) {
	t.Parallel()
	rows := table(compatibility(t), "### Keys")
	if len(rows) == 0 {
		t.Fatal("docs/compatibility.md has no table of the keys")
	}
	// load reads the sample after change was applied to the table that holds
	// the last part of key.
	load := func(key string, change func(table map[string]any, name string)) (fileConfig, error) {
		var config map[string]any
		if _, err := toml.Decode(v1(t, "config.toml"), &config); err != nil {
			t.Fatal(err)
		}
		at, parts := config, strings.Split(key, ".")
		for _, part := range parts[:len(parts)-1] {
			switch next := at[part].(type) {
			case map[string]any:
				at = next
			case []map[string]any:
				at = next[0]
			default:
				t.Fatalf("the sample has no table %s for %s", part, key)
			}
		}
		change(at, parts[len(parts)-1])
		var text bytes.Buffer
		if err := toml.NewEncoder(&text).Encode(config); err != nil {
			t.Fatal(err)
		}
		return loadConfig(newHome(t, text.String(), ""))
	}
	seconds := func(d time.Duration) int64 { return int64(d / time.Second) }
	numbers := map[string]func(fileConfig) int64{
		"vault.timeout_seconds":   func(c fileConfig) int64 { return seconds(c.Vaults[0].Timeout()) },
		"vault.max_age_days":      func(c fileConfig) int64 { return daysUntilStale(c.Vaults[0]) },
		"review.timeout_seconds":  func(c fileConfig) int64 { return seconds(c.Review.timeout()) },
		"review.max_prompt_bytes": func(c fileConfig) int64 { return int64(c.Review.maxPromptBytes()) },
		"review.max_calls":        func(c fileConfig) int64 { return int64(c.Review.maxCalls()) },
		"review.context_lines":    func(c fileConfig) int64 { return int64(c.Review.contextLines()) },
	}
	for _, row := range rows {
		key, fallback, allowed := strings.Trim(row[0], "`"), row[2], row[3]
		config, err := load(key, func(table map[string]any, name string) { delete(table, name) })
		if refused := err != nil; refused != (fallback == "required") {
			t.Errorf("%s is documented as %q; without it: %v", key, fallback, err)
		}
		read := numbers[key]
		delete(numbers, key)
		if read == nil {
			if _, err := strconv.ParseInt(fallback, 10, 64); err == nil {
				t.Errorf("%s: no test reads the default %s", key, fallback)
			}
			continue
		}
		if got := strconv.FormatInt(read(config), 10); got != fallback {
			t.Errorf("%s: the default is %s, documented as %s", key, got, fallback)
		}
		var least, most int64
		if _, err := fmt.Sscanf(allowed, "%d to %d", &least, &most); err != nil {
			t.Errorf("%s: the range %q is not like \"1 to 9\"", key, allowed)
			continue
		}
		try := func(value int64, usable bool) {
			_, err := load(key, func(table map[string]any, name string) { table[name] = value })
			if (err == nil) != usable {
				t.Errorf("%s = %d: %v, documented are %s", key, value, err, allowed)
			}
		}
		try(least, true)
		try(least-1, false)
		try(most, true)
		if most < math.MaxInt64 {
			try(most+1, false)
		}
	}
	for key := range numbers {
		t.Errorf("the default of %s is not documented", key)
	}
}

// daysUntilStale is the number of whole days a refresh is good for.
func daysUntilStale(s vault.Source) int64 {
	for days := range 1000 {
		if s.Stale(refreshedAt, refreshedAt.AddDate(0, 0, days).Add(time.Second)) {
			return int64(days)
		}
	}
	return -1
}
