package devicebinding_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
)

func TestBind_FirstBindingCreatesActive(t *testing.T) {
	env := newTestEnv(t)

	result := env.bind("user-1", "fp-1", "cred-1")

	require.NotNil(t, result.Binding)
	assert.True(t, result.Binding.State == devicebinding.StateActive)
	assert.False(t, result.Idempotent)
	assert.Nil(t, result.Migration)
	assert.Equal(t, testInstance, result.Binding.InstanceID)
	assert.Equal(t, "fp-1", result.Binding.Fingerprint)
	assert.Equal(t, "user-1", result.Binding.UserID)
	assert.Equal(t, "cred-1", result.Binding.CredentialID)
	assert.False(t, result.Binding.EffectiveAt.IsZero())
	assert.Equal(t, int64(1), result.Binding.Version)

	stored, err := env.store.Get(t.Context(), testInstance, result.Binding.ID)
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateActive, stored.State)
	assert.Equal(t, 1, env.store.Count())
}

// Edge: 同指纹重复绑定 —— 相同请求幂等；同指纹不同凭据被拒绝。
func TestBind_SameFingerprintRepeat(t *testing.T) {
	env := newTestEnv(t)

	first := env.bind("user-1", "fp-same", "cred-a")
	firstID := first.Binding.ID

	// Exact repeat is idempotent and creates no row.
	repeat := env.bind("user-1", "fp-same", "cred-a")
	assert.True(t, repeat.Idempotent)
	assert.Equal(t, firstID, repeat.Binding.ID)
	assert.Equal(t, 1, env.store.Count())

	// Same fingerprint but a different credential is a fingerprint conflict.
	env.activeCredential("cred-b", "user-1")
	_, err := env.svc.Bind(t.Context(), devicebinding.BindCommand{
		InstanceID:   testInstance,
		UserID:       "user-1",
		Fingerprint:  "fp-same",
		CredentialID: "cred-b",
	})
	require.ErrorIs(t, err, devicebinding.ErrFingerprintBound)
	assert.Equal(t, 1, env.store.Count())

	// The same fingerprint cannot be moved to another user.
	env.activeCredential("cred-c", "user-2")
	_, err = env.svc.Bind(t.Context(), devicebinding.BindCommand{
		InstanceID:   testInstance,
		UserID:       "user-2",
		Fingerprint:  "fp-same",
		CredentialID: "cred-c",
	})
	require.ErrorIs(t, err, devicebinding.ErrFingerprintBound)

	// The rejected credential has no active binding.
	_, err = env.store.GetActiveByCredential(t.Context(), testInstance, "cred-b")
	require.ErrorIs(t, err, devicebinding.ErrBindingNotFound)
}

// Happy path: old device alive -> new device migration -> confirmation cut-over.
func TestMigration_StartConfirmCutover(t *testing.T) {
	env := newTestEnv(t)

	old := env.bind("user-1", "fp-old", "cred-old")
	require.Equal(t, devicebinding.StateActive, old.Binding.State)

	started := env.bind("user-1", "fp-new", "cred-new")
	require.NotNil(t, started.Migration)
	pair := started.Migration
	assert.NotEmpty(t, pair.ID)
	assert.Equal(t, pair.ID, pair.Old.MigrationID)
	assert.Equal(t, pair.ID, pair.New.MigrationID)
	assert.Equal(t, devicebinding.RoleOld, pair.Old.MigrationRole)
	assert.Equal(t, devicebinding.RoleNew, pair.New.MigrationRole)
	assert.Equal(t, devicebinding.StateOldPendingUnbind, pair.Old.State)
	assert.Equal(t, devicebinding.StateNewPendingConfirm, pair.New.State)
	assert.Equal(t, int64(2), pair.Old.Version) // old row CAS Active -> pending
	assert.Equal(t, int64(1), pair.New.Version)

	// During migration the user has no active binding.
	_, err := env.store.GetActiveByUser(t.Context(), testInstance, "user-1")
	require.ErrorIs(t, err, devicebinding.ErrBindingNotFound)

	env.clock.Advance(2 * time.Minute)
	confirmed, err := env.svc.ConfirmMigration(t.Context(), devicebinding.ConfirmCommand{
		InstanceID:  testInstance,
		MigrationID: pair.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateUnbound, confirmed.Old.State)
	assert.Equal(t, devicebinding.StateActive, confirmed.New.State)
	assert.Equal(t, int64(3), confirmed.Old.Version) // pending -> unbound
	assert.Equal(t, int64(2), confirmed.New.Version) // pending -> active
	assert.Equal(t, env.clock.Now(), confirmed.New.EffectiveAt)

	// The new binding is the single active binding for user and credential.
	activeUser, err := env.store.GetActiveByUser(t.Context(), testInstance, "user-1")
	require.NoError(t, err)
	assert.Equal(t, pair.New.ID, activeUser.ID)
	activeCred, err := env.store.GetActiveByCredential(t.Context(), testInstance, "cred-new")
	require.NoError(t, err)
	assert.Equal(t, pair.New.ID, activeCred.ID)
	_, err = env.store.GetActiveByCredential(t.Context(), testInstance, "cred-old")
	require.ErrorIs(t, err, devicebinding.ErrBindingNotFound)

	// Confirmation is idempotent.
	again, err := env.svc.ConfirmMigration(t.Context(), devicebinding.ConfirmCommand{
		InstanceID:  testInstance,
		MigrationID: pair.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateActive, again.New.State)
	assert.Equal(t, 2, env.store.Count())
}

// Edge: 迁移中再次迁移 —— 不同新设备被拒绝；同一新设备重试幂等。
func TestMigration_AgainWhileInProgress(t *testing.T) {
	env := newTestEnv(t)
	env.bind("user-1", "fp-old", "cred-old")
	started := env.bind("user-1", "fp-new", "cred-new")
	migrationID := started.Migration.ID
	newID := started.Binding.ID

	// A third device trying to migrate while the first migration is open.
	env.activeCredential("cred-third", "user-1")
	_, err := env.svc.Bind(t.Context(), devicebinding.BindCommand{
		InstanceID:   testInstance,
		UserID:       "user-1",
		Fingerprint:  "fp-third",
		CredentialID: "cred-third",
	})
	require.ErrorIs(t, err, devicebinding.ErrMigrationInProgress)
	assert.Equal(t, 2, env.store.Count())

	// Retrying the exact same replacement request is idempotent.
	retry := env.bind("user-1", "fp-new", "cred-new")
	assert.True(t, retry.Idempotent)
	assert.Equal(t, migrationID, retry.Migration.ID)
	assert.Equal(t, newID, retry.Binding.ID)
	assert.Equal(t, 2, env.store.Count())

	// The in-flight migration is discoverable for the user.
	inFlight, err := env.store.FindMigrationByUser(t.Context(), testInstance, "user-1")
	require.NoError(t, err)
	assert.Len(t, inFlight, 2)
}

// Edge: 凭据已吊销 —— 绑定入口直接拒绝且不写行。
func TestBind_CredentialRevoked(t *testing.T) {
	env := newTestEnv(t)
	old := env.bind("user-1", "fp-old", "cred-old")

	env.creds.Put(&devicebinding.Credential{
		InstanceID: testInstance, ID: "cred-dead", UserID: "user-1",
		Status: devicebinding.CredentialStatusRevoked,
	})
	_, err := env.svc.Bind(t.Context(), devicebinding.BindCommand{
		InstanceID:   testInstance,
		UserID:       "user-1",
		Fingerprint:  "fp-new",
		CredentialID: "cred-dead",
	})
	require.ErrorIs(t, err, devicebinding.ErrCredentialRevoked)
	assert.Equal(t, 1, env.store.Count())

	// The old binding remains active and usable.
	active, err := env.store.GetActiveByUser(t.Context(), testInstance, "user-1")
	require.NoError(t, err)
	assert.Equal(t, old.Binding.ID, active.ID)

	// An unknown credential is reported as not found.
	_, err = env.svc.Bind(t.Context(), devicebinding.BindCommand{
		InstanceID:   testInstance,
		UserID:       "user-1",
		Fingerprint:  "fp-new2",
		CredentialID: "cred-missing",
	})
	require.ErrorIs(t, err, devicebinding.ErrCredentialNotFound)
}

// Edge: 凭据在确认前被吊销 —— 迁移安全中止，旧绑定恢复 active。
func TestConfirm_NewCredentialRevokedAborts(t *testing.T) {
	env := newTestEnv(t)
	env.bind("user-1", "fp-old", "cred-old")
	started := env.bind("user-1", "fp-new", "cred-new")

	env.creds.SetRevoked("cred-new")
	_, err := env.svc.ConfirmMigration(t.Context(), devicebinding.ConfirmCommand{
		InstanceID:  testInstance,
		MigrationID: started.Migration.ID,
	})
	require.ErrorIs(t, err, devicebinding.ErrCredentialRevoked)

	pair, err := env.store.ListByMigration(t.Context(), testInstance, started.Migration.ID)
	require.NoError(t, err)
	states := map[string]devicebinding.State{}
	for _, b := range pair {
		states[b.MigrationRole] = b.State
	}
	assert.Equal(t, devicebinding.StateActive, states[devicebinding.RoleOld])
	assert.Equal(t, devicebinding.StateRevoked, states[devicebinding.RoleNew])

	active, err := env.store.GetActiveByUser(t.Context(), testInstance, "user-1")
	require.NoError(t, err)
	assert.Equal(t, started.Migration.Old.ID, active.ID)
}

// Edge: 绑定已被并发解绑 —— 确认时旧侧 CAS 落空，状态机放行新侧切换。
func TestConfirm_OldBindingConcurrentlyUnbound(t *testing.T) {
	env := newTestEnv(t)
	env.bind("user-1", "fp-old", "cred-old")
	started := env.bind("user-1", "fp-new", "cred-new")
	pair := started.Migration

	// Another actor (e.g. the user unbinding the old device elsewhere)
	// unbound the old side while the migration was pending.
	unboundOld, err := env.svc.Unbind(t.Context(), devicebinding.UnbindCommand{
		InstanceID: testInstance,
		BindingID:  pair.Old.ID,
		Reason:     "user unbound old device from another session",
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateUnbound, unboundOld.State)

	confirmed, err := env.svc.ConfirmMigration(t.Context(), devicebinding.ConfirmCommand{
		InstanceID:  testInstance,
		MigrationID: pair.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateUnbound, confirmed.Old.State)
	assert.Equal(t, devicebinding.StateActive, confirmed.New.State)

	active, err := env.store.GetActiveByUser(t.Context(), testInstance, "user-1")
	require.NoError(t, err)
	assert.Equal(t, pair.New.ID, active.ID)
}

// Variant: the old credential is revoked concurrently; confirmation still
// completes the cut-over to the valid new binding.
func TestConfirm_OldCredentialRevokedConcurrently(t *testing.T) {
	env := newTestEnv(t)
	env.bind("user-1", "fp-old", "cred-old")
	started := env.bind("user-1", "fp-new", "cred-new")
	pair := started.Migration

	revoked, err := env.svc.RevokeCredential(t.Context(), devicebinding.RevokeCredentialCommand{
		InstanceID:   testInstance,
		CredentialID: "cred-old",
		Reason:       "old credential revoked by admin",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, revoked)

	confirmed, err := env.svc.ConfirmMigration(t.Context(), devicebinding.ConfirmCommand{
		InstanceID:  testInstance,
		MigrationID: pair.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateRevoked, confirmed.Old.State)
	assert.Equal(t, devicebinding.StateActive, confirmed.New.State)
}

func TestUnbind_CASVersionConflictAndTerminal(t *testing.T) {
	env := newTestEnv(t)
	bound := env.bind("user-1", "fp-1", "cred-1")
	bindingID := bound.Binding.ID

	// Stale expected version loses the CAS.
	_, err := env.svc.Unbind(t.Context(), devicebinding.UnbindCommand{
		InstanceID:      testInstance,
		BindingID:       bindingID,
		ExpectedVersion: 999,
	})
	require.ErrorIs(t, err, devicebinding.ErrConcurrentUpdate)

	unbound, err := env.svc.Unbind(t.Context(), devicebinding.UnbindCommand{
		InstanceID: testInstance,
		BindingID:  bindingID,
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateUnbound, unbound.State)

	// Unbinding a terminal binding is rejected.
	_, err = env.svc.Unbind(t.Context(), devicebinding.UnbindCommand{
		InstanceID: testInstance,
		BindingID:  bindingID,
	})
	require.ErrorIs(t, err, devicebinding.ErrBindingTerminal)
}

func TestCancelMigration_RestoresOld(t *testing.T) {
	env := newTestEnv(t)
	env.bind("user-1", "fp-old", "cred-old")
	started := env.bind("user-1", "fp-new", "cred-new")

	cancelled, err := env.svc.CancelMigration(t.Context(), devicebinding.CancelCommand{
		InstanceID:  testInstance,
		MigrationID: started.Migration.ID,
		Reason:      "user cancelled",
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateActive, cancelled.Old.State)
	assert.Equal(t, devicebinding.StateUnbound, cancelled.New.State)

	active, err := env.store.GetActiveByUser(t.Context(), testInstance, "user-1")
	require.NoError(t, err)
	assert.Equal(t, started.Migration.Old.ID, active.ID)
}

func TestResolveConflict_ChooseNew(t *testing.T) {
	env := newTestEnv(t)
	env.bind("user-1", "fp-old", "cred-old")
	started := env.bind("user-1", "fp-new", "cred-new")

	marked, err := env.svc.MarkConflict(t.Context(), devicebinding.MarkConflictCommand{
		InstanceID:  testInstance,
		MigrationID: started.Migration.ID,
		Reason:      "double bind detected",
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateDualConflict, marked.Old.State)
	assert.Equal(t, devicebinding.StateDualConflict, marked.New.State)

	resolved, err := env.svc.ResolveConflict(t.Context(), devicebinding.ResolveConflictCommand{
		InstanceID:  testInstance,
		MigrationID: started.Migration.ID,
		Winner:      devicebinding.RoleNew,
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateUnbound, resolved.Old.State)
	assert.Equal(t, devicebinding.StateActive, resolved.New.State)

	_, err = env.svc.ResolveConflict(t.Context(), devicebinding.ResolveConflictCommand{
		InstanceID:  testInstance,
		MigrationID: started.Migration.ID,
		Winner:      "sideways",
	})
	require.ErrorIs(t, err, devicebinding.ErrInvalidBinding)
}

func TestResolveConflict_ChooseOld(t *testing.T) {
	env := newTestEnv(t)
	env.bind("user-1", "fp-old", "cred-old")
	started := env.bind("user-1", "fp-new", "cred-new")
	_, err := env.svc.MarkConflict(t.Context(), devicebinding.MarkConflictCommand{
		InstanceID: testInstance, MigrationID: started.Migration.ID,
	})
	require.NoError(t, err)

	resolved, err := env.svc.ResolveConflict(t.Context(), devicebinding.ResolveConflictCommand{
		InstanceID:  testInstance,
		MigrationID: started.Migration.ID,
		Winner:      devicebinding.RoleOld,
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateActive, resolved.Old.State)
	assert.Equal(t, devicebinding.StateUnbound, resolved.New.State)

	active, err := env.store.GetActiveByUser(t.Context(), testInstance, "user-1")
	require.NoError(t, err)
	assert.Equal(t, started.Migration.Old.ID, active.ID)
}

func TestRevokeCredential_TransitionsAllNonTerminal(t *testing.T) {
	env := newTestEnv(t)
	env.bind("user-1", "fp-1", "cred-shared")

	revoked, err := env.svc.RevokeCredential(t.Context(), devicebinding.RevokeCredentialCommand{
		InstanceID:   testInstance,
		CredentialID: "cred-shared",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, revoked)

	binding, err := env.store.Get(t.Context(), testInstance, mustFirstID(t, env))
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateRevoked, binding.State)

	// Revoking again touches no non-terminal rows.
	revoked, err = env.svc.RevokeCredential(t.Context(), devicebinding.RevokeCredentialCommand{
		InstanceID:   testInstance,
		CredentialID: "cred-shared",
	})
	require.NoError(t, err)
	assert.Equal(t, 0, revoked)
}

func TestBind_InvalidCommand(t *testing.T) {
	env := newTestEnv(t)
	_, err := env.svc.Bind(context.Background(), devicebinding.BindCommand{
		InstanceID:   testInstance,
		UserID:       "u",
		Fingerprint:  "fp",
		CredentialID: "",
	})
	require.ErrorIs(t, err, devicebinding.ErrInvalidBinding)
}

func TestErrorsAreSentinelWrappable(t *testing.T) {
	err := fmt.Errorf("%w: detail", devicebinding.ErrMigrationInProgress)
	assert.True(t, errors.Is(err, devicebinding.ErrMigrationInProgress))
}

func mustFirstID(t *testing.T, env *testEnv) string {
	t.Helper()
	rows, err := env.store.ListByCredential(t.Context(), testInstance, "cred-shared")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	return rows[0].ID
}
