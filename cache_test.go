package tlsrevocation

import (
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// An answer is used for an hour, or until it expires, and then asked for again. If there's no
// newer one, the last one is used until it expires; after that, it's returned with an error,
// and asked for again when that's older than whoever needs it has patience for.
func TestCached(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		down := errors.New("down")
		give := func(value string, issued, expires time.Duration) answer[string] {
			return answer[string]{value, start.Add(issued), start.Add(expires)}
		}
		var none answer[string]
		var c cached[string]
		asked := 0
		for _, step := range []struct {
			at       time.Duration // since the start
			patience time.Duration
			answer   answer[string]
			err      error
			asks     bool // whether it asks for an answer
			want     string
			wantErr  error
		}{
			{0, retryAfter, none, down, true, "", down},
			{59 * time.Second, retryAfter, none, nil, false, "", down},
			{time.Minute, maxAge, none, nil, false, "", down}, // there's no hurry
			{time.Minute, retryAfter, give("a", 0, 4*time.Hour), nil, true, "a", nil},
			{time.Hour, retryAfter, none, nil, false, "a", nil},
			{time.Hour + time.Minute, retryAfter, none, down, true, "a", nil},                            // it still holds
			{2 * time.Hour, retryAfter, none, nil, false, "a", nil},                                      // so it's not asked for again soon
			{2*time.Hour + time.Minute, retryAfter, give("older", -1, 9*time.Hour), nil, true, "a", nil}, // than the last one
			{4*time.Hour - 1, retryAfter, none, down, true, "a", nil},
			{4 * time.Hour, retryAfter, none, down, true, "a", down}, // expired, although it was asked for just before
			{4*time.Hour + 59*time.Second, retryAfter, none, nil, false, "a", down},
			{4*time.Hour + time.Minute, retryAfter, give("older", -1, 9*time.Hour), nil, true, "a", errOlder},
			{5 * time.Hour, maxAge, none, nil, false, "a", errOlder},
			{5*time.Hour + time.Minute, maxAge, give("b", 0, 5*time.Hour+10*time.Minute), nil, true, "b", nil}, // as old as the last one
			{5*time.Hour + 9*time.Minute, retryAfter, none, nil, false, "b", nil},
			{5*time.Hour + 10*time.Minute, retryAfter, give("c", time.Hour, 9*time.Hour), nil, true, "c", nil}, // before the hour is over, as b expired
		} {
			time.Sleep(time.Until(start.Add(step.at)))
			before := asked
			got, err := c.get(step.patience, func() (answer[string], error) {
				asked++
				return step.answer, step.err
			})
			if got != step.want || err != step.wantErr || (asked > before) != step.asks {
				t.Errorf("after %v: %q, %v, asked %v; want %q, %v, %v", step.at, got, err, asked > before, step.want, step.wantErr, step.asks)
			}
		}
	})
}

// Whoever needs an answer that's being asked for waits for it, instead of asking too
func TestCachedOnce(t *testing.T) {
	var c cache[string, string]
	var wg sync.WaitGroup
	asked, started := 0, make(chan struct{}, 100)
	for range cap(started) {
		wg.Go(func() {
			started <- struct{}{}
			got, err := c.get("key", maxAge, func() (answer[string], error) {
				asked++
				for len(started) < cap(started) { // until the others need it too
					time.Sleep(time.Millisecond)
				}
				return answer[string]{"a", time.Now(), time.Now().Add(time.Hour)}, nil
			})
			if got != "a" || err != nil {
				t.Errorf("%q, %v", got, err)
			}
		})
	}
	wg.Wait()
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
}

// The answers nobody needed for two days are dropped, so a program that connects to ever
// more servers doesn't take ever more memory
func TestCacheDropsUnused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c cache[int, string]
		ask := func() (answer[string], error) { return answer[string]{}, nil }
		for hour := range 200 {
			c.get(-1, maxAge, ask) // needed all the time
			c.get(hour, maxAge, ask)
			time.Sleep(time.Hour)
		}
		keys := slices.Sorted(maps.Keys(c.entries))
		if len(keys) != 49 || keys[0] != -1 || keys[1] != 152 || keys[48] != 199 {
			t.Errorf("%d entries: %v", len(keys), keys)
		}
	})
}
