package store

import (
	"sync"
	"time"
)

// In-process caches for what every request (session, API token, role
// bindings) or every inventory change (enrichment rules) reads. Baseline runs
// as one server and every write goes through this Store, so the write paths
// invalidate them; a short TTL bounds what an edit behind the store's back
// (psql) or a revocation takes to show.

// tokenCacheTTL is how long a session or API token lookup is served from
// memory. A logout or revocation through the store takes effect at once.
const tokenCacheTTL = 10 * time.Second

// cacheBackstop bounds how long a write the store didn't make goes unseen in
// the role binding and enrichment rule caches.
const cacheBackstop = time.Minute

// tokenCache holds successful lookups of a secret (session cookie, API token)
// by its hash. Only hits are cached, so random secrets can't grow it; stale
// entries are swept as new ones are added.
type tokenCache[V any] struct {
	mu    sync.Mutex
	m     map[string]tokenEntry[V]
	gen   uint64 // bumped by every invalidation; see put
	swept time.Time
}

type tokenEntry[V any] struct {
	v  V
	at time.Time
}

// get returns the value cached for key if it is still fresh at now, and the
// generation to pass to put.
func (c *tokenCache[V]) get(key string, now time.Time) (V, bool, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok {
		return e.v, false, c.gen
	}
	if now.Sub(e.at) >= tokenCacheTTL {
		delete(c.m, key)
		// A miss returns the zero value: callers scan into it.
		var zero V
		return zero, false, c.gen
	}
	return e.v, true, c.gen
}

// put caches v as read at now, unless the cache was invalidated since gen
// was read: a lookup that raced a logout must not cache the session it ended.
func (c *tokenCache[V]) put(key string, v V, gen uint64, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return
	}
	if c.m == nil {
		c.m = make(map[string]tokenEntry[V])
	}
	if now.Sub(c.swept) >= tokenCacheTTL {
		for k, e := range c.m {
			if now.Sub(e.at) >= tokenCacheTTL {
				delete(c.m, k)
			}
		}
		c.swept = now
	}
	c.m[key] = tokenEntry[V]{v, now}
}

// drop forgets key.
func (c *tokenCache[V]) drop(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	delete(c.m, key)
}

// dropFunc forgets every value f matches.
func (c *tokenCache[V]) dropFunc(f func(V) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for k, e := range c.m {
		if f(e.v) {
			delete(c.m, k)
		}
	}
}

// cached holds one value loaded as a whole (every role binding, every
// enrichment rule) until invalidated or cacheBackstop passes. Callers share
// the value and must not modify it.
type cached[T any] struct {
	mu  sync.Mutex
	v   T
	at  time.Time // zero: not loaded
	gen uint64
}

// load returns the cached value, calling fetch when there is none or it is
// older than cacheBackstop.
func (c *cached[T]) load(fetch func() (T, error)) (T, error) {
	c.mu.Lock()
	if !c.at.IsZero() && time.Since(c.at) < cacheBackstop {
		v := c.v
		c.mu.Unlock()
		return v, nil
	}
	gen := c.gen
	c.mu.Unlock()
	v, err := fetch()
	if err != nil {
		return v, err
	}
	c.mu.Lock()
	// An invalidation while fetching may have committed after the read.
	if c.gen == gen {
		c.v, c.at = v, time.Now()
	}
	c.mu.Unlock()
	return v, nil
}

// invalidate drops the value. Call it after the write commits, so a load
// that started before can't cache what it read.
func (c *cached[T]) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero T
	c.v, c.at = zero, time.Time{}
	c.gen++
}
