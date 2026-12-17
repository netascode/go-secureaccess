package secureaccess

import (
	"context"
	"fmt"
	"net/http"
	"sync"
)

// gateMode is the kind of traffic a request belongs to.
type gateMode int

const (
	modeRead gateMode = iota
	modeWrite
)

func (m gateMode) String() string {
	if m == modeRead {
		return "read"
	}
	return "write"
}

// gateModeOf returns the mode of requests with the given HTTP method: GET,
// HEAD and OPTIONS read, all other methods write.
func gateModeOf(method string) gateMode {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return modeRead
	}
	return modeWrite
}

// modeGate enforces mutual exclusion between READ (GET) traffic and WRITE
// (mutating) traffic. It is fair, so neither mode can starve the other: while
// one mode is active and the other has requests waiting, new requests of the
// active mode wait as well, and once the active mode drains, all requests of
// the other mode waiting at that time are admitted together.
type modeGate struct {
	mu sync.Mutex
	// active counts the running requests of each mode; at most one mode is
	// active at a time.
	active [2]int
	// waiting counts the requests of each mode waiting to be admitted.
	waiting [2]int
	// admit is closed and replaced to admit all waiting requests of a mode.
	admit [2]chan struct{}
}

// newModeGate returns an open gate.
func newModeGate() *modeGate {
	return &modeGate{admit: [2]chan struct{}{make(chan struct{}), make(chan struct{})}}
}

// gateHoldKey is the context key of a gateHold.
type gateHoldKey struct{}

// gateHold records in a context that its holder already has access of mode
// to gate.
type gateHold struct {
	gate *modeGate
	mode gateMode
}

// withHold returns a context recording that its holder already has access of
// mode m to g, so that requests made with it do not wait for access again.
func (g *modeGate) withHold(ctx context.Context, m gateMode) context.Context {
	return context.WithValue(ctx, gateHoldKey{}, gateHold{gate: g, mode: m})
}

// acquire blocks until a request of mode m may run, and returns the function
// that ends it. With a context that already holds access of mode m (see
// withHold), it returns at once. With one that holds the other mode, it
// returns an error, as waiting would deadlock. It returns ctx.Err() if ctx is
// done first.
func (g *modeGate) acquire(ctx context.Context, m gateMode) (func(), error) {
	if h, ok := ctx.Value(gateHoldKey{}).(gateHold); ok && h.gate == g {
		if h.mode == m {
			return func() {}, nil
		}
		return nil, fmt.Errorf("cannot make a %s request while holding %s access", m, h.mode)
	}
	if err := g.enter(ctx, m); err != nil {
		return nil, err
	}
	return func() { g.leave(m) }, nil
}

// enter registers a request of mode m, waiting until it is admitted.
func (g *modeGate) enter(ctx context.Context, m gateMode) error {
	o := 1 - m

	g.mu.Lock()
	if g.active[o] == 0 && g.waiting[o] == 0 {
		g.active[m]++
		g.mu.Unlock()
		return nil
	}
	g.waiting[m]++
	admit := g.admit[m]
	g.mu.Unlock()

	select {
	case <-admit:
		return nil
	case <-ctx.Done():
	}

	g.mu.Lock()
	select {
	case <-admit:
		// Admitted at the same time: give the slot back.
		g.mu.Unlock()
		g.leave(m)
		return ctx.Err()
	default:
	}
	g.waiting[m]--
	g.promote(o)
	g.mu.Unlock()
	return ctx.Err()
}

// leave unregisters a request of mode m registered by enter.
func (g *modeGate) leave(m gateMode) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.active[m]--
	if g.active[m] == 0 {
		g.promote(1 - m)
	}
}

// promote admits the waiting requests that may run now, trying mode prefer
// first. Waiting requests of a mode are admitted when the other mode is not
// active, unless their own mode is active and the other has requests waiting:
// those go first. g.mu must be held.
func (g *modeGate) promote(prefer gateMode) {
	for _, x := range [2]gateMode{prefer, 1 - prefer} {
		if g.waiting[x] == 0 || g.active[1-x] > 0 {
			continue
		}
		if g.active[x] > 0 && g.waiting[1-x] > 0 {
			continue
		}
		g.active[x] += g.waiting[x]
		g.waiting[x] = 0
		close(g.admit[x])
		g.admit[x] = make(chan struct{})
	}
}
