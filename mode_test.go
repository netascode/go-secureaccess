package secureaccess

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// tryEnter reports whether acquiring mode m succeeds within a short time, and
// a function leaving the gate again if it did.
func tryEnter(t *testing.T, g *modeGate, m gateMode) (bool, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	release, err := g.acquire(ctx, m)
	if err != nil {
		return false, nil
	}
	return true, release
}

// enterAsync starts entering mode m and returns a channel receiving the
// release function once admitted.
func enterAsync(g *modeGate, m gateMode) <-chan func() {
	ch := make(chan func(), 1)
	go func() {
		release, err := g.acquire(context.Background(), m)
		if err == nil {
			ch <- release
		}
	}()
	return ch
}

func waitAdmitted(t *testing.T, ch <-chan func(), what string) func() {
	t.Helper()
	select {
	case release := <-ch:
		return release
	case <-time.After(time.Second):
		t.Fatalf("%s not admitted", what)
		return nil
	}
}

func TestModeGateExclusion(t *testing.T) {
	g := newModeGate()
	r1, _ := g.acquire(context.Background(), modeRead)
	r2, _ := g.acquire(context.Background(), modeRead)
	if ok, _ := tryEnter(t, g, modeWrite); ok {
		t.Fatal("write admitted while reads run")
	}
	r1()
	r2()
	ok, w := tryEnter(t, g, modeWrite)
	if !ok {
		t.Fatal("write not admitted once reads ended")
	}
	if ok, _ := tryEnter(t, g, modeRead); ok {
		t.Fatal("read admitted while a write runs")
	}
	w()
}

// A waiting write is not starved by reads that keep overlapping: new reads
// wait behind it.
func TestModeGateWriteNotStarved(t *testing.T) {
	g := newModeGate()
	r1, _ := g.acquire(context.Background(), modeRead)
	write := enterAsync(g, modeWrite)
	time.Sleep(20 * time.Millisecond)

	if ok, _ := tryEnter(t, g, modeRead); ok {
		t.Fatal("new read admitted while a write waits")
	}
	read := enterAsync(g, modeRead)
	time.Sleep(20 * time.Millisecond)
	r1()

	w := waitAdmitted(t, write, "write")
	select {
	case <-read:
		t.Fatal("read admitted while the write runs")
	case <-time.After(20 * time.Millisecond):
	}
	w()
	waitAdmitted(t, read, "read")()
}

// Likewise, a waiting read is not starved by writes.
func TestModeGateReadNotStarved(t *testing.T) {
	g := newModeGate()
	w1, _ := g.acquire(context.Background(), modeWrite)
	read := enterAsync(g, modeRead)
	time.Sleep(20 * time.Millisecond)
	write := enterAsync(g, modeWrite)
	time.Sleep(20 * time.Millisecond)
	w1()

	r := waitAdmitted(t, read, "read")
	r()
	waitAdmitted(t, write, "write")()
}

// All reads waiting when a write ends are admitted together.
func TestModeGateAdmitsWaitingBatch(t *testing.T) {
	g := newModeGate()
	w, _ := g.acquire(context.Background(), modeWrite)
	a, b := enterAsync(g, modeRead), enterAsync(g, modeRead)
	time.Sleep(20 * time.Millisecond)
	w()
	ra, rb := waitAdmitted(t, a, "read a"), waitAdmitted(t, b, "read b")
	ra()
	rb()
}

// A waiting write that gives up lets the reads queued behind it in.
func TestModeGateCancelledWaitReleasesQueue(t *testing.T) {
	g := newModeGate()
	r1, _ := g.acquire(context.Background(), modeRead)
	if ok, _ := tryEnter(t, g, modeWrite); ok { // waits, then gives up
		t.Fatal("write admitted while a read runs")
	}
	ok, r2 := tryEnter(t, g, modeRead)
	if !ok {
		t.Fatal("read not admitted after the waiting write gave up")
	}
	r1()
	r2()

	// Also with a read queued while the write was still waiting.
	r1, _ = g.acquire(context.Background(), modeRead)
	ctx, cancel := context.WithCancel(context.Background())
	writeErr := make(chan error, 1)
	go func() {
		_, err := g.acquire(ctx, modeWrite)
		writeErr <- err
	}()
	time.Sleep(20 * time.Millisecond)
	read := enterAsync(g, modeRead)
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-writeErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("write: got %v, want context.Canceled", err)
	}
	waitAdmitted(t, read, "queued read")()
	r1()
	ok, w := tryEnter(t, g, modeWrite)
	if !ok {
		t.Fatal("gate not idle at the end")
	}
	w()
}

// A context holding read access makes reads without waiting, and refuses
// writes instead of deadlocking.
func TestModeGateHold(t *testing.T) {
	g := newModeGate()
	release, _ := g.acquire(context.Background(), modeRead)
	ctx := g.withHold(context.Background(), modeRead)
	enterAsync(g, modeWrite) // waits for the read
	time.Sleep(20 * time.Millisecond)

	if ok, r := tryEnter(t, g, modeRead); ok {
		t.Fatal("read without hold admitted while a write waits")
	} else if r != nil {
		r()
	}
	if r, err := g.acquire(ctx, modeRead); err != nil {
		t.Fatalf("read with hold: %v", err)
	} else {
		r()
	}
	if _, err := g.acquire(ctx, modeWrite); err == nil {
		t.Fatal("write with read hold: got no error")
	}
	if _, err := newModeGate().acquire(ctx, modeWrite); err != nil {
		t.Fatalf("hold of another gate: %v", err)
	}
	release()
}

// Do waits for running writes before sending a GET, like Get.
func TestDoGetWaitsForWrite(t *testing.T) {
	var inWrite, overlap atomic.Bool
	srv, _ := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			inWrite.Store(true)
			time.Sleep(200 * time.Millisecond)
			inWrite.Store(false)
		} else if inWrite.Load() {
			overlap.Store(true)
		}
		_, _ = w.Write([]byte(`[]`))
	})
	client := newTestClient(t, srv.URL)
	ctx := context.Background()
	if _, err := client.Get(ctx, "/warm"); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = client.Post(ctx, "/w", "{}")
	}()
	time.Sleep(50 * time.Millisecond)
	req, _ := client.NewReq(ctx, "GET", "/r", nil)
	if _, err := client.Do(req); err != nil {
		t.Fatal(err)
	}
	<-done
	if overlap.Load() {
		t.Error("Do(GET) reached the server while a POST was running")
	}
}

// Paging holds read access: a write waits for all pages, and pages are not
// held up by a write queued meanwhile.
func TestPaginationHoldsReadAccess(t *testing.T) {
	var writes, readsDuringWrite atomic.Int32
	srv, _ := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			writes.Add(1)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		time.Sleep(30 * time.Millisecond)
		if writes.Load() > 0 {
			readsDuringWrite.Add(1)
		}
		page := r.URL.Query().Get("page")
		if page == "3" {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		_, _ = w.Write([]byte(`[` + page + `]`))
	})
	client := newTestClient(t, srv.URL)
	ctx := context.Background()

	pages := make(chan error, 1)
	go func() {
		_, err := client.GetAllWithPaginator(ctx, "/r", NewPageLimitListPagination(WithLimit(1)))
		pages <- err
	}()
	time.Sleep(10 * time.Millisecond)
	if _, err := client.Post(ctx, "/w", "{}"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-pages:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("pagination did not finish")
	}
	if n := readsDuringWrite.Load(); n != 0 {
		t.Errorf("%d pages requested after the write", n)
	}
}
