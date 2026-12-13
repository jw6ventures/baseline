package gateway

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jw6ventures/baseline/internal/enrichment"
	"github.com/jw6ventures/baseline/internal/store"
)

// fakeEnrichStore records the host ids RunHost looked CIs up for, so a test
// can assert the coalescing queue ran each host. block, when non-nil, holds
// each ListCIs call open until it is closed, keeping RunHost in flight;
// entered, when non-nil, receives each call's host id as it starts.
type fakeEnrichStore struct {
	mu      sync.Mutex
	calls   []string // the HostIDs of each ListCIs call, in order
	block   chan struct{}
	entered chan string
}

func (f *fakeEnrichStore) ListEnrichmentRules(ctx context.Context) ([]store.EnrichmentRule, error) {
	return nil, nil
}

func (f *fakeEnrichStore) ListHosts(ctx context.Context) ([]store.Host, error) {
	return nil, nil
}

func (f *fakeEnrichStore) ListCIs(ctx context.Context, filt store.CIFilter) ([]store.CI, error) {
	if len(filt.HostIDs) > 0 {
		f.mu.Lock()
		f.calls = append(f.calls, filt.HostIDs[0])
		f.mu.Unlock()
		if f.entered != nil {
			f.entered <- filt.HostIDs[0]
		}
	}
	if f.block != nil {
		<-f.block
	}
	return nil, nil
}

func (f *fakeEnrichStore) ContainerFacts(ctx context.Context, ciIDs []string) (map[string]map[string]string, error) {
	return nil, nil
}

func (f *fakeEnrichStore) ApplyDerived(ctx context.Context, actor store.Actor, derives []store.CIDerive) error {
	return nil
}

func (f *fakeEnrichStore) seen(hostID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.calls {
		if h == hostID {
			return true
		}
	}
	return false
}

func (f *fakeEnrichStore) count(hostID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, h := range f.calls {
		if h == hostID {
			n++
		}
	}
	return n
}

// pending returns the number of host ids awaiting enrichment.
func (g *Gateway) pending() int {
	g.enrichMu.Lock()
	defer g.enrichMu.Unlock()
	return len(g.enrichPend)
}

// waitFor blocks until cond holds or the deadline passes; it fails the test
// on timeout.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within 2s")
}

// TestEnrichQueueCoalesces checks the dedupe queue: a burst of nudges for one
// host leaves a single pending entry, and every distinct host is eventually
// enriched. The worker runs via RunEnrich, owned by the test context; no
// database is needed, the runner's store seam is faked.
func TestEnrichQueueCoalesces(t *testing.T) {
	fs := &fakeEnrichStore{block: make(chan struct{}), entered: make(chan string, 8)}
	g := New(nil, nil, nil)
	g.Enrich = &enrichment.Runner{Store: fs}
	testCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.RunEnrich(testCtx)

	// Put hostA in flight (blocked in ListCIs), so the burst below can only
	// queue, never be dequeued mid-burst.
	g.enrichHost("hostA")
	select {
	case <-fs.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("RunHost for hostA did not start")
	}

	// A burst of nudges for one host while a RunHost is in flight: the queue
	// must hold at most one pending entry for that host, not one per nudge.
	for range 4 {
		g.enrichHost("hostA")
	}
	g.enrichHost("hostB")
	if n := g.pending(); n != 2 {
		t.Fatalf("pending = %d, want 2 (one per distinct host)", n)
	}

	close(fs.block) // let the in-flight RunHost finish; the queue drains

	waitFor(t, func() bool { return g.pending() == 0 && fs.seen("hostA") && fs.seen("hostB") })
	if !fs.seen("hostA") || !fs.seen("hostB") {
		t.Fatalf("hosts not enriched: %+v", fs.calls)
	}
	// hostA was nudged 5 times but must not run 5 times: at most one run per
	// pass plus one for a nudge that landed mid-run.
	if n := fs.count("hostA"); n > 2 {
		t.Errorf("hostA ran %d times, want at most 2", n)
	}
}

// TestEnrichWorkerOutlivesStreamContext is the regression for the blocker
// where the worker was bound to the first agent stream's context: RunEnrich
// is owned by the server context (main.go), and enrichHost takes no context,
// so a nudge is enriched regardless of which stream sent it.
func TestEnrichWorkerOutlivesStreamContext(t *testing.T) {
	fs := &fakeEnrichStore{}
	g := New(nil, nil, nil)
	g.Enrich = &enrichment.Runner{Store: fs}

	serverCtx, cancelServer := context.WithCancel(context.Background())
	defer cancelServer()
	go g.RunEnrich(serverCtx)

	g.enrichHost("hostC")
	waitFor(t, func() bool { return g.pending() == 0 && fs.seen("hostC") })
}
