package devicebinding_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
)

func TestStateStringAndParseRoundTrip(t *testing.T) {
	for _, state := range devicebinding.AllStates() {
		label := state.String()
		parsed, err := devicebinding.ParseState(label)
		require.NoError(t, err)
		assert.Equal(t, state, parsed)
	}

	_, err := devicebinding.ParseState("not-a-state")
	require.ErrorIs(t, err, devicebinding.ErrInvalidState)

	var scanned devicebinding.State
	require.NoError(t, scanned.Scan([]byte("dual_conflict")))
	assert.Equal(t, devicebinding.StateDualConflict, scanned)

	value, err := devicebinding.StateNewPendingConfirm.Value()
	require.NoError(t, err)
	assert.Equal(t, "new_pending_confirm", value)
}

func TestTransitionTable(t *testing.T) {
	allowed := map[devicebinding.State][]devicebinding.State{
		devicebinding.StateActive: {
			devicebinding.StateOldPendingUnbind,
			devicebinding.StateDualConflict,
			devicebinding.StateUnbound,
			devicebinding.StateRevoked,
		},
		devicebinding.StateOldPendingUnbind: {
			devicebinding.StateActive,
			devicebinding.StateUnbound,
			devicebinding.StateDualConflict,
			devicebinding.StateRevoked,
		},
		devicebinding.StateNewPendingConfirm: {
			devicebinding.StateActive,
			devicebinding.StateUnbound,
			devicebinding.StateDualConflict,
			devicebinding.StateRevoked,
		},
		devicebinding.StateDualConflict: {
			devicebinding.StateActive,
			devicebinding.StateUnbound,
			devicebinding.StateRevoked,
		},
	}

	for from, targets := range allowed {
		for _, to := range devicebinding.AllStates() {
			expected := false
			for _, allowedTo := range targets {
				if to == allowedTo {
					expected = true
				}
			}
			assert.Equal(t, expected, devicebinding.TransitionAllowed(from, to),
				"transition %s -> %s expected %v", from, to, expected)
			err := devicebinding.EnsureTransition(from, to)
			if expected {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, devicebinding.ErrInvalidTransition)
			}
		}
	}

	assert.True(t, devicebinding.StateUnbound.IsTerminal())
	assert.True(t, devicebinding.StateRevoked.IsTerminal())
	for _, state := range []devicebinding.State{
		devicebinding.StateActive,
		devicebinding.StateOldPendingUnbind,
		devicebinding.StateNewPendingConfirm,
		devicebinding.StateDualConflict,
	} {
		assert.False(t, state.IsTerminal(), "%s should not be terminal", state)
		assert.False(t, devicebinding.TransitionAllowed(state, state), "self transitions are not allowed")
	}

	for _, terminal := range []devicebinding.State{devicebinding.StateUnbound, devicebinding.StateRevoked} {
		for _, to := range devicebinding.AllStates() {
			assert.False(t, devicebinding.TransitionAllowed(terminal, to),
				"terminal state %s cannot transition to %s", terminal, to)
		}
	}
}
