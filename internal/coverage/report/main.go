// Command report prints what the coverage evaluation finds, as Markdown:
//
//	go run ./internal/coverage/report
package main

import (
	"context"
	"os"

	"github.com/andrewrong/privguard/internal/coverage"
)

func main() {
	os.Exit(coverage.Main(context.Background(), coverage.Files(), coverage.RealChecks(), os.Stdout, os.Stderr))
}
