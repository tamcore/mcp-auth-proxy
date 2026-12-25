package upstream

import (
	"context"
	"testing"
	"testing/synctest"
)

// lateContext ends when the test says so, and starts its functions only later,
// as a context does that has woken its readers first.
type lateContext struct {
	context.Context
	done  chan struct{}
	err   error
	start []func()
}

func (c *lateContext) Done() <-chan struct{} { return c.done }
func (c *lateContext) Err() error            { return c.err }

func (c *lateContext) AfterFunc(f func()) func() bool {
	c.start = append(c.start, f)
	return func() bool { return true }
}

func TestCheckRunsAlsoIfTheCallReturnsFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := &lateContext{Context: t.Context(), done: make(chan struct{})}
		ran := make(chan struct{}, 2)
		stop := whenDone(ctx, func() { ran <- struct{}{} })
		if len(ctx.start) != 1 {
			t.Fatalf("%d functions wait for the context, want one", len(ctx.start))
		}
		ctx.err = context.Canceled
		close(ctx.done)
		synctest.Wait()
		if len(ran) != 0 {
			t.Fatal("the context has started the function already; this test needs the time before that")
		}
		stop()
		synctest.Wait()
		if len(ran) != 1 {
			t.Fatalf("the check ran %d times after the call returned, want once", len(ran))
		}
		ctx.start[0]()
		synctest.Wait()
		if len(ran) != 1 {
			t.Errorf("the late start of the context ran a second check")
		}
	})
}

func TestCheckFollowsTheContext(t *testing.T) {
	for _, ended := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ran := make(chan struct{}, 2)
			stop := whenDone(ctx, func() { ran <- struct{}{} })
			want := 0
			if ended {
				cancel()
				want = 1
			}
			synctest.Wait()
			stop()
			synctest.Wait()
			if len(ran) != want {
				t.Errorf("ended %t: the check ran %d times, want %d", ended, len(ran), want)
			}
		})
	}
}
