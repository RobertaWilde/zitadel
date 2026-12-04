// Package devicebinding implements the migration state machine for the
// binding between a device fingerprint, a user and the credential that
// authenticates the device.
//
// # Problem it solves
//
// When a user replaces their device, the binding of the old device stays
// effective, so the new device cannot be bound. The migration flow models
// the hand-over as an explicit state machine:
//
//   - StateOldPendingUnbind: the old binding is still known but waiting to
//     be unbound once the new device is confirmed.
//   - StateNewPendingConfirm: the new binding is registered and waiting for
//     confirmation/cut-over.
//   - StateDualConflict: two bindings compete for the same user, credential
//     or fingerprint and require an explicit resolution.
//
// StateActive is the only effective state. StateUnbound and StateRevoked are
// terminal.
//
// # Relationship with the existing device and credential models
//
// The fingerprint uses the same identifier space as
// [github.com/zitadel/zitadel/internal/domain.UserAgent.FingerprintID],
// which is persisted on sessions (session user agent). The credential ID
// references the existing credential records, e.g.
// `zitadel.user_passkeys.token_id` (WebAuthn/passkey credentials managed by
// the v3 user repository). This package is additive: it does not change the
// OAuth2 device authorization flow in internal/domain/device_auth.go nor the
// passkey lifecycle.
//
// # Storage invariants
//
// The `device_bindings` table records the required tuple
// (fingerprint, user, credential, state, effective_at). Partial unique
// indexes enforce that a credential has at most one active binding and a
// user has at most one active device binding. The in-memory reference
// repository enforces the same invariants for tests and local tooling.
package devicebinding
