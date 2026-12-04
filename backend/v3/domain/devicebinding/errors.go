package devicebinding

import "errors"

// Sentinel errors for the device binding state machine. Callers should use
// [errors.Is] to branch on them; messages may carry contextual details.
var (
	// ErrInvalidState is returned when a persisted state label is unknown.
	ErrInvalidState = errors.New("devicebinding: invalid binding state")
	// ErrInvalidBinding is returned when a command or binding violates
	// structural validation (missing fingerprint, user, credential ...).
	ErrInvalidBinding = errors.New("devicebinding: invalid binding")
	// ErrBindingNotFound is returned when no binding matches a lookup.
	ErrBindingNotFound = errors.New("devicebinding: binding not found")
	// ErrMigrationNotFound is returned when a migration id has no pair.
	ErrMigrationNotFound = errors.New("devicebinding: migration not found")
	// ErrFingerprintBound is returned when a device fingerprint is already
	// bound to another user or credential.
	ErrFingerprintBound = errors.New("devicebinding: fingerprint already bound")
	// ErrCredentialActive is returned when a credential already has an active
	// binding (the one-active-binding-per-credential invariant).
	ErrCredentialActive = errors.New("devicebinding: credential already has an active binding")
	// ErrUserActiveBinding is returned when a user already has an active
	// device binding and the operation would create a second one.
	ErrUserActiveBinding = errors.New("devicebinding: user already has an active device binding")
	// ErrMigrationInProgress is returned when a new migration is requested
	// while an in-flight migration for the same user exists.
	ErrMigrationInProgress = errors.New("devicebinding: migration already in progress")
	// ErrMigrationCompleted is returned when a completed migration is acted
	// upon as if it were still in flight.
	ErrMigrationCompleted = errors.New("devicebinding: migration already completed")
	// ErrCredentialNotFound is returned by a credential lookup when the
	// credential does not exist.
	ErrCredentialNotFound = errors.New("devicebinding: credential not found")
	// ErrCredentialUserMismatch is returned when a credential belongs to a
	// different user than the binding command targets.
	ErrCredentialUserMismatch = errors.New("devicebinding: credential belongs to another user")
	// ErrCredentialRevoked is returned when the credential backing a bind
	// or confirmation has been revoked.
	ErrCredentialRevoked = errors.New("devicebinding: credential revoked")
	// ErrConcurrentUpdate is returned when an optimistic CAS update affects
	// zero rows because the binding was changed concurrently.
	ErrConcurrentUpdate = errors.New("devicebinding: binding was modified concurrently")
	// ErrBindingTerminal is returned when an operation targets a binding in a
	// terminal state that does not allow the requested transition.
	ErrBindingTerminal = errors.New("devicebinding: binding is in a terminal state")
	// ErrInvalidTransition is returned for a state transition outside the
	// explicit transition table.
	ErrInvalidTransition = errors.New("devicebinding: illegal state transition")
	// ErrDualConflict is returned when competing bindings require explicit
	// conflict resolution.
	ErrDualConflict = errors.New("devicebinding: dual binding conflict")
)
