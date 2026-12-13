package store

import (
	"testing"
	"time"

	"github.com/jw6ventures/baseline/internal/rbac"
)

// An expired entry is a miss with the zero value: lookups scan the fresh
// row into what get returns, so stale fields (a token's roles) must not
// carry over into the refreshed value.
func TestTokenCacheExpiredMissIsZero(t *testing.T) {
	var c tokenCache[APIToken]
	now := time.Now()
	_, _, gen := c.get("k", now)
	c.put("k", APIToken{Name: "t", Roles: []rbac.Role{"viewer"}}, gen, now)

	if v, ok, _ := c.get("k", now.Add(tokenCacheTTL-time.Millisecond)); !ok || v.Name != "t" {
		t.Fatalf("fresh get = %+v, %v; want the cached token", v, ok)
	}
	v, ok, _ := c.get("k", now.Add(tokenCacheTTL))
	if ok || v.Name != "" || v.Roles != nil {
		t.Fatalf("expired get = %+v, %v; want a zero-value miss", v, ok)
	}
}
