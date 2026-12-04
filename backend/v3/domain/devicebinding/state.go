package devicebinding

import (
	"database/sql/driver"
	"fmt"
)

// State is the lifecycle state of a device binding row.
//
// The numeric values are only used inside the process; persistence uses the
// stable string labels returned by [State.String] and the Postgres enum
// `zitadel.device_binding_state`.
type State uint8

const (
	// StateActive is the only effective binding state.
	//
	// At most one active binding exists per credential and per user; the
	// database enforces this with partial unique indexes.
	StateActive State = iota
	// StateOldPendingUnbind is the old side of a device migration:
	// the previous device binding is waiting to be unbound.
	StateOldPendingUnbind
	// StateNewPendingConfirm is the new side of a device migration:
	// the replacement device binding is waiting for confirmation.
	StateNewPendingConfirm
	// StateDualConflict marks a binding that participates in a dual-binding
	// conflict and needs an explicit resolution.
	StateDualConflict
	// StateUnbound is terminal: the binding was unbound by the user or by the
	// migration cut-over.
	StateUnbound
	// StateRevoked is terminal: the underlying credential was revoked.
	StateRevoked
)

// stateNames maps each state to its stable persistence label.
var stateNames = map[State]string{
	StateActive:            "active",
	StateOldPendingUnbind:  "old_pending_unbind",
	StateNewPendingConfirm: "new_pending_confirm",
	StateDualConflict:      "dual_conflict",
	StateUnbound:           "unbound",
	StateRevoked:           "revoked",
}

// ParseState parses a persistence label into a [State].
func ParseState(s string) (State, error) {
	for state, name := range stateNames {
		if name == s {
			return state, nil
		}
	}
	return 0, fmt.Errorf("%w: %q is not a device binding state", ErrInvalidState, s)
}

// MustParseState panics if s is not a valid state label. It is intended for
// tests and static fixtures.
func MustParseState(s string) State {
	state, err := ParseState(s)
	if err != nil {
		panic(err)
	}
	return state
}

// String returns the stable snake_case label used in JSON and SQL.
func (s State) String() string {
	if name, ok := stateNames[s]; ok {
		return name
	}
	return fmt.Sprintf("DeviceBindingState(%d)", uint8(s))
}

// AllStates returns all defined states in declaration order.
func AllStates() []State {
	return []State{
		StateActive,
		StateOldPendingUnbind,
		StateNewPendingConfirm,
		StateDualConflict,
		StateUnbound,
		StateRevoked,
	}
}

// IsTerminal reports whether no further transition is possible.
func (s State) IsTerminal() bool {
	return s == StateUnbound || s == StateRevoked
}

// Value implements [driver.Valuer] so the state can be passed as a SQL
// parameter.
func (s State) Value() (driver.Value, error) {
	if _, ok := stateNames[s]; !ok {
		return nil, fmt.Errorf("%w: %d", ErrInvalidState, uint8(s))
	}
	return s.String(), nil
}

// Scan implements [sql.Scanner] so a state label can be scanned directly.
func (s *State) Scan(src any) error {
	if src == nil {
		return fmt.Errorf("%w: state is NULL", ErrInvalidState)
	}
	var label string
	switch v := src.(type) {
	case string:
		label = v
	case []byte:
		label = string(v)
	default:
		return fmt.Errorf("%w: unsupported scan type %T", ErrInvalidState, src)
	}
	parsed, err := ParseState(label)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// allowedTransitions is the explicit transition table of the migration state
// machine. Every state change performed by the service goes through
// [EnsureTransition]; the repository CAS additionally guards the version.
var allowedTransitions = map[State]map[State]bool{
	StateActive: {
		StateOldPendingUnbind: true, // migration starts
		StateDualConflict:     true, // sweep detects a competing binding
		StateUnbound:          true, // explicit unbind / cut-over of a direct binding
		StateRevoked:          true, // credential revoked
	},
	StateOldPendingUnbind: {
		StateActive:       true, // migration cancelled, old device restored
		StateUnbound:      true, // cut-over completes or concurrent unbind
		StateDualConflict: true, // ambiguous concurrent change
		StateRevoked:      true, // old credential revoked
	},
	StateNewPendingConfirm: {
		StateActive:       true, // confirmation cut-over
		StateUnbound:      true, // migration cancelled
		StateDualConflict: true, // competing binding detected
		StateRevoked:      true, // new credential revoked
	},
	StateDualConflict: {
		StateActive:  true, // conflict resolved in favour of this binding
		StateUnbound: true, // conflict resolved against this binding
		StateRevoked: true, // credential revoked while conflict open
	},
	StateUnbound: {},
	StateRevoked: {},
}

// TransitionAllowed reports whether a transition from one state to another is
// part of the state machine.
func TransitionAllowed(from, to State) bool {
	if from == to {
		return false
	}
	next, ok := allowedTransitions[from]
	if !ok {
		return false
	}
	return next[to]
}

// EnsureTransition returns an error wrapping [ErrInvalidTransition] when the
// transition is not allowed.
func EnsureTransition(from, to State) error {
	if TransitionAllowed(from, to) {
		return nil
	}
	return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, from, to)
}
