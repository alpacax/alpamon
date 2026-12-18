package runner

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/planstep"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlanStepStartAllowsPauseAndRechecksSessionExpiryAfterStoreWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeControlServer{}
		registry := newTestRegistry(server)
		registry.now = time.Now
		client := &ControlClient{workSessions: registry}
		const startingSession = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		tracked := registry.session(startingSession)
		tracked.known, tracked.state, tracked.revision = true, workSessionActive, 7
		tracked.expiresAt = time.Now().Add(time.Second)
		binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{
			ID: startingSession, Revision: 7, ExpiresAt: time.Now().Add(time.Minute),
		}}
		paused := pauseFrame(t, 1)
		waiting := make(chan struct{})
		unblock := make(chan struct{})
		deadline := time.Now().Add(time.Minute)
		guard := planStepStartGuard(binding.beginProcessStart, func() (int64, error) {
			close(waiting)
			<-unblock
			return 0, nil
		}, deadline, deadline.Unix(), func(int64, int64) error { return nil })
		type outcome struct {
			starts int
			err    error
		}
		finished := make(chan outcome, 1)
		go func() {
			release, err := guard()
			if err != nil {
				finished <- outcome{err: err}
				return
			}
			defer release()
			finished <- outcome{starts: 1}
		}()
		<-waiting
		if assert.True(t, registry.actions.TryLock(), "another session's pause must not wait on the store check") {
			registry.actions.Unlock()
			client.HandleMessage(paused)
			assert.Equal(t, workSessionPaused, server.lastResult(t).State)
		}

		time.Sleep(time.Second)
		close(unblock)
		result := <-finished
		require.ErrorIs(t, result.err, errWorkSessionExpired)
		assert.Zero(t, result.starts)
	})
}

func TestPlanStepStartRechecksGrantAfterTakingSessionLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var released bool
		deadline := time.Now().Add(time.Second)
		guard := planStepStartGuard(func() (func(), error) {
			time.Sleep(time.Second)
			return func() { released = true }, nil
		}, func() (int64, error) { return 0, nil }, deadline, deadline.Unix(), func(int64, int64) error { return nil })
		release, err := guard()
		assert.ErrorIs(t, err, planstep.ErrExpired)
		assert.Nil(t, release)
		assert.True(t, released)
	})
}

func TestPlanStepStartRechecksFloorAfterGuard(t *testing.T) {
	now := time.Now()
	floor := now.Unix()
	expiry := now.Unix() + 30
	released := false
	guard := planStepStartGuard(func() (func(), error) {
		floor = expiry
		return func() { released = true }, nil
	}, func() (int64, error) { return 0, nil }, now.Add(time.Minute), expiry,
		func(_, expiry int64) error {
			if floor >= expiry {
				return planstep.ErrExpired
			}
			return nil
		})
	_, err := guard()
	assert.ErrorIs(t, err, planstep.ErrExpired)
	assert.True(t, released)
}

func TestPlanStepExitWriteRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		err := retryPlanStepExit(t.Context(), time.Now().Add(5*time.Second), func(context.Context) error {
			attempts++
			if attempts == 1 {
				return errors.New("transient write failure")
			}
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, 2, attempts)
	})
}

func TestPlanStepExitWriteStopsWithinBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		err := retryPlanStepExit(t.Context(), start.Add(time.Hour), func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		})
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, 30*time.Second, time.Since(start))
	})
}
