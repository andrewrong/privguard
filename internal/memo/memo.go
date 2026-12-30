// Package memo remembers, for the length of one run, what was already found out.
package memo

import (
	"context"
	"sync"
)

// Listing is the question which files a commit of a repository has: everything
// that goes into asking git.
type Listing struct{ Dir, Commit, Env string }

// tag is the context key of the answers to the questions K.
type tag[K comparable] struct{}

// With returns a context under which Do remembers the answers to the questions
// K. Each sort of question has a type K of its own, with answers of one type.
func With[K comparable](ctx context.Context) context.Context {
	return context.WithValue(ctx, tag[K]{}, &sync.Map{})
}

// Do is the answer to key: the one ask gave before under ctx, or else the one
// it gives now. A failure is not remembered. Without With, Do only asks. The
// answer is shared: a caller does not change it.
func Do[K comparable, V any](ctx context.Context, key K, ask func() (V, error)) (V, error) {
	known, _ := ctx.Value(tag[K]{}).(*sync.Map)
	if known == nil {
		return ask()
	}
	if answer, ok := known.Load(key); ok {
		return answer.(V), nil
	}
	answer, err := ask()
	if err == nil {
		known.Store(key, answer)
	}
	return answer, err
}
