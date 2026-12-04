package devicebinding

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// BindCommand is the request to bind a device (or start a migration when the
// user already has an active binding on another device).
type BindCommand struct {
	InstanceID   string
	UserID       string
	Fingerprint  string
	CredentialID string
}

func (c BindCommand) validate() error {
	if c.InstanceID == "" {
		return fmt.Errorf("%w: instance_id is required", ErrInvalidBinding)
	}
	if c.UserID == "" {
		return fmt.Errorf("%w: user_id is required", ErrInvalidBinding)
	}
	if c.Fingerprint == "" {
		return fmt.Errorf("%w: fingerprint is required", ErrInvalidBinding)
	}
	if c.CredentialID == "" {
		return fmt.Errorf("%w: credential_id is required", ErrInvalidBinding)
	}
	return nil
}

// BindResult is the outcome of [Service.Bind].
type BindResult struct {
	// Binding is the binding the caller should track: the active binding for
	// a first/repeat bind, or the new pending side of a migration.
	Binding *Binding
	// Migration is the started migration pair, nil for a plain first bind or
	// an idempotent repeat of an active binding.
	Migration *MigrationPair
	// Idempotent is true when the request was a safe retry of existing state.
	Idempotent bool
}

// MigrationPair groups the old and new binding of one device migration.
type MigrationPair struct {
	ID  string
	Old *Binding
	New *Binding
}

// ConfirmCommand confirms the replacement device and performs cut-over.
type ConfirmCommand struct {
	InstanceID  string
	MigrationID string
}

// CancelCommand aborts an in-flight migration and restores the old binding.
type CancelCommand struct {
	InstanceID  string
	MigrationID string
	Reason      string
}

// UnbindCommand removes a binding. ExpectedVersion is optional; when zero the
// current version is read and used for the CAS.
type UnbindCommand struct {
	InstanceID      string
	BindingID       string
	ExpectedVersion int64
	Reason          string
}

// ResolveConflictCommand resolves a dual-binding conflict by choosing a winner.
type ResolveConflictCommand struct {
	InstanceID  string
	MigrationID string
	Winner      string // RoleOld or RoleNew
	Reason      string
}

// MarkConflictCommand marks the bindings of a migration as dual_conflict.
type MarkConflictCommand struct {
	InstanceID  string
	MigrationID string
	Reason      string
}

// RevokeCredentialCommand revokes all non-terminal bindings of a credential.
type RevokeCredentialCommand struct {
	InstanceID   string
	CredentialID string
	Reason       string
}

// Service is the device binding migration state machine.
//
// It coordinates the [Repository] and an optional [CredentialLookup] and
// encodes all transition rules and edge-case handling. The service is safe
// for concurrent use; every multi-row change runs in a store transaction and
// every state change uses optimistic version CAS.
type Service struct {
	store     Store
	creds     CredentialLookup
	now       func() time.Time
	newID     func(prefix string) string
	batchSize int
	staleTTL  time.Duration
}

// ServiceOption configures a [Service].
type ServiceOption func(*Service)

// WithClock overrides the clock used for state effective times (tests).
func WithClock(now func() time.Time) ServiceOption {
	return func(s *Service) { s.now = now }
}

// WithIDGenerator overrides the ID generator.
func WithIDGenerator(gen func(prefix string) string) ServiceOption {
	return func(s *Service) { s.newID = gen }
}

// WithCredentialLookup wires the credential status source.
func WithCredentialLookup(lookup CredentialLookup) ServiceOption {
	return func(s *Service) { s.creds = lookup }
}

// WithScanBatchSize sets the page size of the migration scan.
func WithScanBatchSize(size int) ServiceOption {
	return func(s *Service) {
		if size > 0 {
			s.batchSize = size
		}
	}
}

// WithStaleMigrationThreshold sets the age after which an in-flight migration
// is reported as stale by the scan.
func WithStaleMigrationThreshold(ttl time.Duration) ServiceOption {
	return func(s *Service) { s.staleTTL = ttl }
}

// NewService creates a device binding service.
func NewService(store Store, opts ...ServiceOption) *Service {
	s := &Service{
		store:     store,
		now:       func() time.Time { return time.Now().UTC() },
		newID:     defaultID,
		batchSize: 1000,
		staleTTL:  24 * time.Hour,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func defaultID(prefix string) string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// crypto/rand failure is not recoverable in practice; fall back to
		// time-based uniqueness rather than panicking.
		return prefix + "_" + fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return prefix + "_" + hex.EncodeToString(raw[:])
}

func (s *Service) currentTime() time.Time {
	return s.now().UTC()
}

// Bind registers a device binding or starts the migration from the user's
// current active device to the supplied device.
//
// Edge handling:
//   - Repeated binding of the same fingerprint+credential is idempotent.
//   - Same fingerprint with a different credential is rejected.
//   - A second migration while one is in flight is rejected unless it is a
//     retry of the exact same replacement request.
//   - A revoked/unknown credential is rejected before any row is written.
func (s *Service) Bind(ctx context.Context, cmd BindCommand) (*BindResult, error) {
	if err := cmd.validate(); err != nil {
		return nil, err
	}
	now := s.currentTime()

	if err := s.checkCredential(ctx, cmd.InstanceID, cmd.CredentialID, cmd.UserID); err != nil {
		return nil, err
	}

	// Same fingerprint: either an idempotent retry or a fingerprint conflict.
	existingFP, err := s.store.FindLiveByFingerprint(ctx, cmd.InstanceID, cmd.Fingerprint)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	if existingFP != nil {
		if existingFP.UserID != cmd.UserID {
			return nil, fmt.Errorf("%w: fingerprint %s belongs to user %s",
				ErrFingerprintBound, cmd.Fingerprint, existingFP.UserID)
		}
		if existingFP.CredentialID == cmd.CredentialID {
			switch existingFP.State {
			case StateActive:
				return &BindResult{Binding: existingFP.Clone(), Idempotent: true}, nil
			case StateOldPendingUnbind, StateNewPendingConfirm:
				pair, pairErr := s.loadPair(ctx, cmd.InstanceID, existingFP.MigrationID)
				if pairErr != nil {
					return nil, pairErr
				}
				return &BindResult{Binding: existingFP.Clone(), Migration: pair, Idempotent: true}, nil
			case StateDualConflict:
				return nil, fmt.Errorf("%w: migration %s", ErrDualConflict, existingFP.MigrationID)
			}
		}
		return nil, fmt.Errorf("%w: fingerprint %s is bound to credential %s",
			ErrFingerprintBound, cmd.Fingerprint, existingFP.CredentialID)
	}

	// The credential must not be active on another binding.
	activeCred, err := s.store.GetActiveByCredential(ctx, cmd.InstanceID, cmd.CredentialID)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	if activeCred != nil {
		if activeCred.UserID == cmd.UserID && activeCred.Fingerprint == cmd.Fingerprint {
			return &BindResult{Binding: activeCred.Clone(), Idempotent: true}, nil
		}
		return nil, fmt.Errorf("%w: credential %s is active on binding %s",
			ErrCredentialActive, cmd.CredentialID, activeCred.ID)
	}

	// A migration in flight leaves the user without an active binding (the
	// old side is already pending unbind). Check for it before the
	// first-bind path so a second device cannot slip through.
	inFlight, err := s.store.FindMigrationByUser(ctx, cmd.InstanceID, cmd.UserID)
	if err != nil {
		return nil, err
	}
	if len(inFlight) > 0 {
		migrationID := inFlight[0].MigrationID
		for _, candidate := range inFlight {
			if candidate.State == StateNewPendingConfirm &&
				candidate.Fingerprint == cmd.Fingerprint &&
				candidate.CredentialID == cmd.CredentialID {
				pair, pairErr := s.loadPair(ctx, cmd.InstanceID, migrationID)
				if pairErr != nil {
					return nil, pairErr
				}
				return &BindResult{Binding: candidate.Clone(), Migration: pair, Idempotent: true}, nil
			}
		}
		return nil, fmt.Errorf("%w: migration %s for user %s",
			ErrMigrationInProgress, migrationID, cmd.UserID)
	}

	// The user's current active binding decides first-bind vs migration.
	old, err := s.store.GetActiveByUser(ctx, cmd.InstanceID, cmd.UserID)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	if old == nil {
		binding := &Binding{
			ID:           s.newID("bnd"),
			InstanceID:   cmd.InstanceID,
			Fingerprint:  cmd.Fingerprint,
			UserID:       cmd.UserID,
			CredentialID: cmd.CredentialID,
			State:        StateActive,
			EffectiveAt:  now,
			Version:      1,
			Reason:       "device bound",
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := s.store.Insert(ctx, binding); err != nil {
			return nil, err
		}
		return &BindResult{Binding: binding.Clone()}, nil
	}

	if old.Fingerprint == cmd.Fingerprint && old.CredentialID == cmd.CredentialID {
		return &BindResult{Binding: old.Clone(), Idempotent: true}, nil
	}

	return s.startMigration(ctx, cmd, old, now)
}

// startMigration creates the migration pair atomically: the old active binding
// is CAS-transitioned to old_pending_unbind and the new binding is inserted
// as new_pending_confirm. The old-row CAS is the serialization point against
// concurrent migration starts.
func (s *Service) startMigration(ctx context.Context, cmd BindCommand, old *Binding, now time.Time) (*BindResult, error) {
	migrationID := s.newID("mig")
	newBinding := &Binding{
		ID:            s.newID("bnd"),
		InstanceID:    cmd.InstanceID,
		Fingerprint:   cmd.Fingerprint,
		UserID:        cmd.UserID,
		CredentialID:  cmd.CredentialID,
		State:         StateNewPendingConfirm,
		EffectiveAt:   now,
		MigrationID:   migrationID,
		MigrationRole: RoleNew,
		Version:       1,
		Reason:        "replacement device registered; awaiting confirmation",
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	err := s.store.WithTransaction(ctx, func(tx Repository) error {
		updatedOld, affected, casErr := tx.CAS(ctx, cmd.InstanceID, old.ID, old.Version,
			[]State{StateActive}, StateOldPendingUnbind, now,
			fmt.Sprintf("migration %s started: replacement fingerprint %s", migrationID, cmd.Fingerprint))
		if casErr != nil {
			return casErr
		}
		if affected != 1 || updatedOld == nil {
			return fmt.Errorf("%w: old binding %s version %d no longer active",
				ErrConcurrentUpdate, old.ID, old.Version)
		}
		if attachErr := tx.AttachMigration(ctx, cmd.InstanceID, old.ID, migrationID, RoleOld); attachErr != nil {
			return attachErr
		}
		newBinding.MigrationID = migrationID
		if insertErr := tx.Insert(ctx, newBinding); insertErr != nil {
			return insertErr
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	pair, err := s.loadPair(ctx, cmd.InstanceID, migrationID)
	if err != nil {
		return nil, err
	}
	return &BindResult{Binding: pair.New.Clone(), Migration: pair}, nil
}

// ConfirmMigration confirms the replacement device and performs the cut-over
// atomically: the old binding becomes unbound and the new binding becomes
// active.
//
// If the old binding was unbound/revoked concurrently, the old side is
// considered already released and the new side is activated. If the new
// credential was revoked in the meantime, the migration is aborted and the
// old binding is restored to active.
func (s *Service) ConfirmMigration(ctx context.Context, cmd ConfirmCommand) (*MigrationPair, error) {
	if cmd.InstanceID == "" || cmd.MigrationID == "" {
		return nil, fmt.Errorf("%w: instance_id and migration_id are required", ErrInvalidBinding)
	}
	pair, err := s.loadPair(ctx, cmd.InstanceID, cmd.MigrationID)
	if err != nil {
		return nil, err
	}
	now := s.currentTime()

	if pair.New.State == StateActive {
		return pair, nil // idempotent confirmation
	}
	if pair.New.State.IsTerminal() {
		return nil, fmt.Errorf("%w: new binding %s is %s", ErrMigrationCompleted, pair.New.ID, pair.New.State)
	}

	if err := s.checkCredential(ctx, cmd.InstanceID, pair.New.CredentialID, pair.New.UserID); err != nil {
		if errors.Is(err, ErrCredentialRevoked) {
			if abortErr := s.abortForRevokedNewCredential(ctx, cmd.InstanceID, pair, now); abortErr != nil {
				return nil, abortErr
			}
		}
		return nil, err
	}

	err = s.store.WithTransaction(ctx, func(tx Repository) error {
		// Cut over the old side first so the partial unique indexes on
		// active user/credential stay satisfied.
		oldUpdated, affected, casErr := tx.CAS(ctx, cmd.InstanceID, pair.Old.ID, pair.Old.Version,
			[]State{StateOldPendingUnbind}, StateUnbound, now,
			fmt.Sprintf("migration %s confirmed; old device unbound", cmd.MigrationID))
		if casErr != nil {
			return casErr
		}
		if affected == 0 {
			current, getErr := tx.Get(ctx, cmd.InstanceID, pair.Old.ID)
			if getErr != nil {
				return getErr
			}
			switch current.State {
			case StateUnbound, StateRevoked:
				// The old binding was unbound/revoked concurrently; its side
				// is already released, so cut-over can proceed.
				pair.Old = current
			case StateActive:
				return fmt.Errorf("%w: old binding %s was restored to active (migration cancelled)",
					ErrConcurrentUpdate, pair.Old.ID)
			default:
				return fmt.Errorf("%w: old binding %s is in state %s",
					ErrConcurrentUpdate, pair.Old.ID, current.State)
			}
		} else {
			pair.Old = oldUpdated
		}

		newUpdated, affected, casErr := tx.CAS(ctx, cmd.InstanceID, pair.New.ID, pair.New.Version,
			[]State{StateNewPendingConfirm}, StateActive, now,
			fmt.Sprintf("migration %s confirmed; new device effective", cmd.MigrationID))
		if casErr != nil {
			return casErr
		}
		if affected == 0 {
			current, getErr := tx.Get(ctx, cmd.InstanceID, pair.New.ID)
			if getErr != nil {
				return getErr
			}
			if current.State == StateActive {
				pair.New = current
				return nil // concurrent confirmation won the race
			}
			return fmt.Errorf("%w: new binding %s is in state %s",
				ErrConcurrentUpdate, pair.New.ID, current.State)
		}
		pair.New = newUpdated
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrCredentialActive) || errors.Is(err, ErrUserActiveBinding) {
			_, _ = s.markConflict(ctx, cmd.InstanceID, cmd.MigrationID,
				"confirmation blocked by a competing active binding")
			return nil, fmt.Errorf("%w: migration %s", ErrDualConflict, cmd.MigrationID)
		}
		return nil, err
	}
	return pair, nil
}

// CancelMigration aborts an in-flight migration: the new binding is unbound
// and the old binding is restored to active.
func (s *Service) CancelMigration(ctx context.Context, cmd CancelCommand) (*MigrationPair, error) {
	if cmd.InstanceID == "" || cmd.MigrationID == "" {
		return nil, fmt.Errorf("%w: instance_id and migration_id are required", ErrInvalidBinding)
	}
	pair, err := s.loadPair(ctx, cmd.InstanceID, cmd.MigrationID)
	if err != nil {
		return nil, err
	}
	now := s.currentTime()
	reason := cmd.Reason
	if reason == "" {
		reason = "migration cancelled"
	}

	err = s.store.WithTransaction(ctx, func(tx Repository) error {
		if pair.New.State == StateNewPendingConfirm {
			updated, affected, casErr := tx.CAS(ctx, cmd.InstanceID, pair.New.ID, pair.New.Version,
				[]State{StateNewPendingConfirm}, StateUnbound, now, reason)
			if casErr != nil {
				return casErr
			}
			if affected != 1 {
				current, _ := tx.Get(ctx, cmd.InstanceID, pair.New.ID)
				if current != nil && current.State.IsTerminal() {
					pair.New = current
				} else {
					return fmt.Errorf("%w: new binding %s", ErrConcurrentUpdate, pair.New.ID)
				}
			} else {
				pair.New = updated
			}
		}
		if pair.Old.State == StateOldPendingUnbind {
			updated, affected, casErr := tx.CAS(ctx, cmd.InstanceID, pair.Old.ID, pair.Old.Version,
				[]State{StateOldPendingUnbind}, StateActive, now,
				fmt.Sprintf("migration %s cancelled; old device restored", cmd.MigrationID))
			if casErr != nil {
				return casErr
			}
			if affected != 1 {
				current, _ := tx.Get(ctx, cmd.InstanceID, pair.Old.ID)
				if current != nil && current.State == StateActive {
					pair.Old = current
					return nil
				}
				return fmt.Errorf("%w: old binding %s", ErrConcurrentUpdate, pair.Old.ID)
			}
			pair.Old = updated
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pair, nil
}

// Unbind removes a single binding. It accepts any non-terminal state, which
// covers unbinding an active device as well as unbinding the old side of an
// in-flight migration (the concurrent-unbind edge handled by Confirm).
func (s *Service) Unbind(ctx context.Context, cmd UnbindCommand) (*Binding, error) {
	if cmd.InstanceID == "" || cmd.BindingID == "" {
		return nil, fmt.Errorf("%w: instance_id and binding_id are required", ErrInvalidBinding)
	}
	current, err := s.store.Get(ctx, cmd.InstanceID, cmd.BindingID)
	if err != nil {
		return nil, err
	}
	if current.State.IsTerminal() {
		return current, fmt.Errorf("%w: binding %s is %s", ErrBindingTerminal, cmd.BindingID, current.State)
	}
	expectedVersion := cmd.ExpectedVersion
	if expectedVersion == 0 {
		expectedVersion = current.Version
	}
	now := s.currentTime()
	reason := cmd.Reason
	if reason == "" {
		reason = "binding unbound"
	}
	updated, affected, casErr := s.store.CAS(ctx, cmd.InstanceID, cmd.BindingID, expectedVersion,
		[]State{StateActive, StateOldPendingUnbind, StateNewPendingConfirm, StateDualConflict},
		StateUnbound, now, reason)
	if casErr != nil {
		return nil, casErr
	}
	if affected == 0 {
		return current, fmt.Errorf("%w: binding %s version %d", ErrConcurrentUpdate, cmd.BindingID, expectedVersion)
	}
	return updated, nil
}

// MarkConflict transitions the non-terminal rows of a migration pair to
// StateDualConflict. It is used by the migration sweep when it detects
// competing bindings that the state machine could not resolve automatically.
func (s *Service) MarkConflict(ctx context.Context, cmd MarkConflictCommand) (*MigrationPair, error) {
	if cmd.InstanceID == "" || cmd.MigrationID == "" {
		return nil, fmt.Errorf("%w: instance_id and migration_id are required", ErrInvalidBinding)
	}
	return s.markConflict(ctx, cmd.InstanceID, cmd.MigrationID, cmd.Reason)
}

func (s *Service) markConflict(ctx context.Context, instanceID, migrationID, reason string) (*MigrationPair, error) {
	pair, err := s.loadPair(ctx, instanceID, migrationID)
	if err != nil {
		return nil, err
	}
	if reason == "" {
		reason = "dual binding conflict detected"
	}
	now := s.currentTime()
	err = s.store.WithTransaction(ctx, func(tx Repository) error {
		for _, binding := range []*Binding{pair.Old, pair.New} {
			if binding.State.IsTerminal() || binding.State == StateDualConflict {
				continue
			}
			updated, affected, casErr := tx.CAS(ctx, instanceID, binding.ID, binding.Version,
				[]State{StateActive, StateOldPendingUnbind, StateNewPendingConfirm},
				StateDualConflict, now, reason)
			if casErr != nil {
				return casErr
			}
			if affected != 1 {
				current, _ := tx.Get(ctx, instanceID, binding.ID)
				if current != nil && current.State == StateDualConflict {
					continue
				}
				return fmt.Errorf("%w: binding %s", ErrConcurrentUpdate, binding.ID)
			}
			if binding == pair.Old {
				pair.Old = updated
			} else {
				pair.New = updated
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pair, nil
}

// ResolveConflict resolves a dual-binding conflict by choosing the winning
// side ("old" or "new"). The winner becomes active; the loser is unbound.
func (s *Service) ResolveConflict(ctx context.Context, cmd ResolveConflictCommand) (*MigrationPair, error) {
	if cmd.InstanceID == "" || cmd.MigrationID == "" {
		return nil, fmt.Errorf("%w: instance_id and migration_id are required", ErrInvalidBinding)
	}
	if cmd.Winner != RoleOld && cmd.Winner != RoleNew {
		return nil, fmt.Errorf("%w: winner must be %q or %q", ErrInvalidBinding, RoleOld, RoleNew)
	}
	pair, err := s.loadPair(ctx, cmd.InstanceID, cmd.MigrationID)
	if err != nil {
		return nil, err
	}
	now := s.currentTime()
	reason := cmd.Reason
	if reason == "" {
		reason = "conflict resolved in favour of " + cmd.Winner
	}

	winner, loser := pair.Old, pair.New
	if cmd.Winner == RoleNew {
		winner, loser = pair.New, pair.Old
	}

	err = s.store.WithTransaction(ctx, func(tx Repository) error {
		if !loser.State.IsTerminal() {
			updated, affected, casErr := tx.CAS(ctx, cmd.InstanceID, loser.ID, loser.Version,
				[]State{StateActive, StateOldPendingUnbind, StateNewPendingConfirm, StateDualConflict},
				StateUnbound, now, reason+" (loser)")
			if casErr != nil {
				return casErr
			}
			if affected != 1 {
				current, _ := tx.Get(ctx, cmd.InstanceID, loser.ID)
				if current != nil && current.State.IsTerminal() {
					if cmd.Winner == RoleOld {
						pair.New = current
					} else {
						pair.Old = current
					}
				} else {
					return fmt.Errorf("%w: loser binding %s", ErrConcurrentUpdate, loser.ID)
				}
			} else if cmd.Winner == RoleOld {
				pair.New = updated
			} else {
				pair.Old = updated
			}
		}
		if winner.State != StateActive {
			updated, affected, casErr := tx.CAS(ctx, cmd.InstanceID, winner.ID, winner.Version,
				[]State{StateOldPendingUnbind, StateNewPendingConfirm, StateDualConflict},
				StateActive, now, reason+" (winner)")
			if casErr != nil {
				return casErr
			}
			if affected != 1 {
				current, getErr := tx.Get(ctx, cmd.InstanceID, winner.ID)
				if getErr != nil {
					return getErr
				}
				if current.State != StateActive {
					return fmt.Errorf("%w: winner binding %s is %s", ErrConcurrentUpdate, winner.ID, current.State)
				}
				if cmd.Winner == RoleOld {
					pair.Old = current
				} else {
					pair.New = current
				}
			} else {
				if cmd.Winner == RoleOld {
					pair.Old = updated
				} else {
					pair.New = updated
				}
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrCredentialActive) || errors.Is(err, ErrUserActiveBinding) {
			return nil, fmt.Errorf("%w: migration %s cannot be resolved safely", ErrDualConflict, cmd.MigrationID)
		}
		return nil, err
	}
	return pair, nil
}

// RevokeCredential marks every non-terminal binding referencing the
// credential as revoked. It returns the number of bindings transitioned.
func (s *Service) RevokeCredential(ctx context.Context, cmd RevokeCredentialCommand) (int, error) {
	if cmd.InstanceID == "" || cmd.CredentialID == "" {
		return 0, fmt.Errorf("%w: instance_id and credential_id are required", ErrInvalidBinding)
	}
	rows, err := s.store.ListByCredential(ctx, cmd.InstanceID, cmd.CredentialID)
	if err != nil {
		return 0, err
	}
	now := s.currentTime()
	reason := cmd.Reason
	if reason == "" {
		reason = "credential revoked"
	}
	revoked := 0
	for _, binding := range rows {
		if binding.State.IsTerminal() {
			continue
		}
		_, affected, casErr := s.store.CAS(ctx, cmd.InstanceID, binding.ID, binding.Version,
			[]State{StateActive, StateOldPendingUnbind, StateNewPendingConfirm, StateDualConflict},
			StateRevoked, now, reason)
		if casErr != nil {
			return revoked, casErr
		}
		if affected == 1 {
			revoked++
		}
	}
	return revoked, nil
}

func (s *Service) abortForRevokedNewCredential(ctx context.Context, instanceID string, pair *MigrationPair, now time.Time) error {
	return s.store.WithTransaction(ctx, func(tx Repository) error {
		if pair.New.State == StateNewPendingConfirm {
			if _, affected, err := tx.CAS(ctx, instanceID, pair.New.ID, pair.New.Version,
				[]State{StateNewPendingConfirm}, StateRevoked, now, "new credential revoked before confirmation"); err != nil {
				return err
			} else if affected != 1 {
				return fmt.Errorf("%w: new binding %s", ErrConcurrentUpdate, pair.New.ID)
			}
		}
		if pair.Old.State == StateOldPendingUnbind {
			if _, affected, err := tx.CAS(ctx, instanceID, pair.Old.ID, pair.Old.Version,
				[]State{StateOldPendingUnbind}, StateActive, now, "migration aborted: replacement credential revoked"); err != nil {
				return err
			} else if affected != 1 {
				return fmt.Errorf("%w: old binding %s", ErrConcurrentUpdate, pair.Old.ID)
			}
		}
		return nil
	})
}

func (s *Service) checkCredential(ctx context.Context, instanceID, credentialID, userID string) error {
	if s.creds == nil {
		return nil
	}
	credential, err := s.creds.GetCredential(ctx, instanceID, credentialID)
	if err != nil {
		if errors.Is(err, ErrCredentialRevoked) {
			return fmt.Errorf("%w: credential %s", ErrCredentialRevoked, credentialID)
		}
		return fmt.Errorf("%w: credential %s: %w", ErrCredentialNotFound, credentialID, err)
	}
	if credential == nil {
		return fmt.Errorf("%w: %s", ErrCredentialNotFound, credentialID)
	}
	if credential.Status == CredentialStatusRevoked {
		return fmt.Errorf("%w: credential %s", ErrCredentialRevoked, credentialID)
	}
	if credential.UserID != "" && userID != "" && credential.UserID != userID {
		return fmt.Errorf("%w: credential %s belongs to user %q, request targets %q",
			ErrCredentialUserMismatch, credentialID, credential.UserID, userID)
	}
	return nil
}

func (s *Service) loadPair(ctx context.Context, instanceID, migrationID string) (*MigrationPair, error) {
	rows, err := s.store.ListByMigration(ctx, instanceID, migrationID)
	if err != nil {
		return nil, err
	}
	pair := &MigrationPair{ID: migrationID}
	for _, row := range rows {
		switch row.MigrationRole {
		case RoleOld:
			pair.Old = row
		case RoleNew:
			pair.New = row
		}
	}
	if pair.Old == nil || pair.New == nil {
		return nil, fmt.Errorf("%w: %s", ErrMigrationNotFound, migrationID)
	}
	return pair, nil
}

func isNotFound(err error) bool {
	return errors.Is(err, ErrBindingNotFound) || errors.Is(err, ErrMigrationNotFound)
}
