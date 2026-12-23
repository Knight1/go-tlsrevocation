package tlsrevocation

import (
	"cmp"
	"errors"
	"maps"
	"sync"
	"time"
)

const (
	// maxAge is how long an answer is used before there's a look for a newer one, if it
	// doesn't expire sooner
	maxAge = time.Hour
	// retryAfter is how long it takes to ask again after a failure, if a certificate isn't
	// good without the answer. If it is, that takes maxAge: there's no hurry, and asking a
	// server that's down can hold up a connection.
	retryAfter = time.Minute
	// forgetAfter is how long an answer is kept that nobody needs. That's longer than maxAge,
	// as it's still used if there's no newer one, and long enough for a daily connection.
	forgetAfter = 48 * time.Hour
)

// errOlder is why an answer isn't used that was issued before the last one: it may be a
// replay, such as from before a certificate was revoked
var errOlder = errors.New("the answer is older than the last one")

// answer is an OCSP response, CRL or OneCRL, or what it says
type answer[T any] struct {
	value           T
	issued, expires time.Time
}

// cached is the last answer to a question, which is asked again from time to time. Whoever
// needs it meanwhile waits for that.
type cached[T any] struct {
	mu    sync.Mutex
	last  answer[T]
	err   error     // why there's no newer answer, if the last one has expired
	asked time.Time // when it was last asked for one
}

// get returns the answer: the last one, or a new one from ask if it's time for that. If
// there's none that hasn't expired, it returns an error, along with the last one, if any.
// patience is how long that error counts until it asks again.
func (c *cached[T]) get(patience time.Duration, ask func() (answer[T], error)) (T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	holds := now.Sub(c.asked) < maxAge && now.Before(c.last.expires)
	if c.err != nil {
		holds = now.Sub(c.asked) < patience
	}
	if holds {
		return c.last.value, c.err
	}
	a, err := ask()
	c.asked = time.Now()
	switch {
	case err == nil && !a.issued.Before(c.last.issued):
		c.last, c.err = a, nil
	case c.asked.Before(c.last.expires):
		c.err = nil // the last one still holds
	default:
		c.err = cmp.Or(err, errOlder)
	}
	return c.last.value, c.err
}

// cache is the answers to many questions, by key, without those nobody needed for
// forgetAfter: a program may connect to ever more servers
type cache[K comparable, T any] struct {
	mu      sync.Mutex
	entries map[K]*entry[T]
	swept   time.Time // when it last dropped entries
}

type entry[T any] struct {
	cached[T]
	used time.Time // guarded by the cache's mu
}

// get is cached.get for key
func (c *cache[K, T]) get(key K, patience time.Duration, ask func() (answer[T], error)) (T, error) {
	return c.entry(key).get(patience, ask)
}

func (c *cache[K, T]) entry(key K) *entry[T] {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if now.Sub(c.swept) >= maxAge {
		maps.DeleteFunc(c.entries, func(_ K, e *entry[T]) bool { return now.Sub(e.used) >= forgetAfter })
		c.swept = now
	}
	if c.entries == nil {
		c.entries = make(map[K]*entry[T])
	}
	e, ok := c.entries[key]
	if !ok {
		e = new(entry[T])
		c.entries[key] = e
	}
	e.used = now
	return e
}
