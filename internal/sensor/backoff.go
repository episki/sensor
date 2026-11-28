package sensor

import (
	"math/rand/v2"
	"time"
)

// Backoff is exponential with jitter: the n-th consecutive failure waits a
// random duration in [d/2, d], d = min(Max, Base*2^n).
type Backoff struct {
	Base, Max time.Duration
	failures  int
	rand      func() float64
}

// Next records a failure and returns how long to wait.
func (b *Backoff) Next() time.Duration {
	d := b.Base
	for i := 0; i < b.failures && d < b.Max; i++ {
		d *= 2
	}
	if d > b.Max {
		d = b.Max
	}
	b.failures++
	return Jitter(d, 0.5, b.rand)
}

// Reset records a success.
func (b *Backoff) Reset() { b.failures = 0 }

// Failures is the current consecutive failure count.
func (b *Backoff) Failures() int { return b.failures }

// Jitter returns a random duration in [d*(1-frac), d].
func Jitter(d time.Duration, frac float64, r func() float64) time.Duration {
	if r == nil {
		r = rand.Float64
	}
	if d <= 0 {
		return 0
	}
	return d - time.Duration(float64(d)*frac*r())
}
