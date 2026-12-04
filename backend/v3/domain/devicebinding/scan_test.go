package devicebinding_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
)

func TestScanMigrations_ClassifiesGroupsAndConflicts(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()

	seed := []*devicebinding.Binding{
		// Healthy in-flight pair (recent).
		{ID: "m1-old", InstanceID: testInstance, Fingerprint: "fp-m1-old", UserID: "u-m1", CredentialID: "c-m1-old",
			State: devicebinding.StateOldPendingUnbind, EffectiveAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour),
			UpdatedAt: now.Add(-time.Hour), MigrationID: "m1", MigrationRole: devicebinding.RoleOld, Version: 2},
		{ID: "m1-new", InstanceID: testInstance, Fingerprint: "fp-m1-new", UserID: "u-m1", CredentialID: "c-m1-new",
			State: devicebinding.StateNewPendingConfirm, EffectiveAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour),
			UpdatedAt: now.Add(-time.Minute), MigrationID: "m1", MigrationRole: devicebinding.RoleNew, Version: 1},
		// Orphan new side: old side was concurrently unbound and removed from the group.
		{ID: "m2-new", InstanceID: testInstance, Fingerprint: "fp-m2-new", UserID: "u-m2", CredentialID: "c-m2-new",
			State: devicebinding.StateNewPendingConfirm, EffectiveAt: now, CreatedAt: now, UpdatedAt: now,
			MigrationID: "m2", MigrationRole: devicebinding.RoleNew, Version: 1},
		// Legacy double-bind: two active rows sharing one credential (bypasses new indexes).
		{ID: "dc1", InstanceID: testInstance, Fingerprint: "fp-dc1", UserID: "u-dc", CredentialID: "dup-cred",
			State: devicebinding.StateActive, EffectiveAt: now, CreatedAt: now, UpdatedAt: now, Version: 1},
		{ID: "dc2", InstanceID: testInstance, Fingerprint: "fp-dc2", UserID: "u-dc", CredentialID: "dup-cred",
			State: devicebinding.StateActive, EffectiveAt: now, CreatedAt: now, UpdatedAt: now, Version: 1},
		// Legacy double-bind: two active rows for one user.
		{ID: "du1", InstanceID: testInstance, Fingerprint: "fp-du1", UserID: "dup-user", CredentialID: "c-du1",
			State: devicebinding.StateActive, EffectiveAt: now, CreatedAt: now, UpdatedAt: now, Version: 1},
		{ID: "du2", InstanceID: testInstance, Fingerprint: "fp-du2", UserID: "dup-user", CredentialID: "c-du2",
			State: devicebinding.StateActive, EffectiveAt: now, CreatedAt: now, UpdatedAt: now, Version: 1},
		// Stale in-flight pair (older than the 24h threshold).
		{ID: "m3-old", InstanceID: testInstance, Fingerprint: "fp-m3-old", UserID: "u-m3", CredentialID: "c-m3-old",
			State: devicebinding.StateOldPendingUnbind, EffectiveAt: now.Add(-30 * 24 * time.Hour), CreatedAt: now.Add(-31 * 24 * time.Hour),
			UpdatedAt: now.Add(-30 * 24 * time.Hour), MigrationID: "m3", MigrationRole: devicebinding.RoleOld, Version: 1},
		{ID: "m3-new", InstanceID: testInstance, Fingerprint: "fp-m3-new", UserID: "u-m3", CredentialID: "c-m3-new",
			State: devicebinding.StateNewPendingConfirm, EffectiveAt: now.Add(-30 * 24 * time.Hour), CreatedAt: now.Add(-30 * 24 * time.Hour),
			UpdatedAt: now.Add(-30 * 24 * time.Hour), MigrationID: "m3", MigrationRole: devicebinding.RoleNew, Version: 1},
		// Healthy standalone active and terminal rows.
		{ID: "ok1", InstanceID: testInstance, Fingerprint: "fp-ok", UserID: "u-ok", CredentialID: "c-ok",
			State: devicebinding.StateActive, EffectiveAt: now, CreatedAt: now, UpdatedAt: now, Version: 1},
		{ID: "t1", InstanceID: testInstance, Fingerprint: "fp-t1", UserID: "u-t", CredentialID: "c-t",
			State: devicebinding.StateUnbound, EffectiveAt: now, CreatedAt: now, UpdatedAt: now, Version: 3},
		// Already marked conflict.
		{ID: "cf1", InstanceID: testInstance, Fingerprint: "fp-cf", UserID: "u-cf", CredentialID: "c-cf",
			State: devicebinding.StateDualConflict, EffectiveAt: now, CreatedAt: now, UpdatedAt: now,
			MigrationID: "m9", MigrationRole: devicebinding.RoleNew, Version: 2},
	}
	env.store.Seed(seed...)

	// Batch size is 2 in the test env, so paging is exercised.
	report, err := env.svc.ScanMigrations(t.Context(), testInstance)
	require.NoError(t, err)
	assert.Equal(t, len(seed), report.Scanned)
	assert.Equal(t, 3, report.Migrations) // m1, m2, m3 groups
	assert.Less(t, report.Elapsed, 500*time.Millisecond)

	classifications := map[devicebinding.Classification]int{}
	migrationByID := map[string]devicebinding.Classification{}
	conflictIDs := map[string]bool{}
	for _, item := range report.Anomalies {
		classifications[item.Classification]++
		if item.MigrationID != "" {
			migrationByID[item.MigrationID] = item.Classification
		}
		if item.Classification == devicebinding.ClassificationDualConflict && item.Binding != nil {
			conflictIDs[item.Binding.ID] = true
		}
	}

	assert.Equal(t, devicebinding.ClassificationMigrationInFlight, migrationByID["m1"])
	assert.Equal(t, devicebinding.ClassificationMigrationStale, migrationByID["m3"])
	assert.Equal(t, devicebinding.ClassificationMigrationOrphan, migrationByID["m2"])

	// Four rows from the two detected double-binds plus the pre-marked conflict.
	assert.Contains(t, conflictIDs, "dc1")
	assert.Contains(t, conflictIDs, "dc2")
	assert.Contains(t, conflictIDs, "du1")
	assert.Contains(t, conflictIDs, "du2")
	assert.Contains(t, conflictIDs, "cf1")
	assert.Equal(t, 5, classifications[devicebinding.ClassificationDualConflict])
	assert.Equal(t, 1, classifications[devicebinding.ClassificationMigrationInFlight])
	assert.Equal(t, 1, classifications[devicebinding.ClassificationMigrationStale])
	assert.GreaterOrEqual(t, classifications[devicebinding.ClassificationMigrationOrphan], 1)

	// dc1, dc2 (shared credential), du1, du2 (shared user) and ok1.
	assert.Equal(t, 5, report.StateCounts[devicebinding.StateActive])
}
