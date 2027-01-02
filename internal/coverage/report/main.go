// Command report prints what the coverage evaluation finds, as Markdown:
//
//	go run ./internal/coverage/report
//
// With "model" it gives the cases of the daily review to a model instead, through
// the command after "--", and prints what the model caught:
//
//	go run ./internal/coverage/report model -- command [argument...]
package main

import (
	"context"
	"os"
	"time"

	"github.com/andrewrong/privguard/internal/coverage"
)

func main() {
	ctx := context.Background()
	if len(os.Args) > 1 && os.Args[1] == "model" {
		m := coverage.Model{Files: coverage.Files(), Checks: coverage.RealChecks(), Today: time.Now(), Timeout: coverage.ModelTimeout}
		os.Exit(coverage.ModelMain(ctx, m, os.Args[2:], os.Stdout, os.Stderr))
	}
	os.Exit(coverage.Main(ctx, coverage.Files(), coverage.RealChecks(), os.Stdout, os.Stderr))
}
