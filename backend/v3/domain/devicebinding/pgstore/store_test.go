package pgstore_test

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding/pgstore"
	"github.com/zitadel/zitadel/backend/v3/storage/database"
	"github.com/zitadel/zitadel/backend/v3/storage/database/dialect/postgres"
	"github.com/zitadel/zitadel/backend/v3/storage/database/dialect/postgres/embedded"
)

const testInstance = "inst-pg"

var (
	pgPool      database.PoolTest
	pgStop      func()
	pgAvailable bool
)

type staticCredentials struct {
	mu   sync.Mutex
	rev  map[string]bool
	user map[string]string
}

func newStaticCredentials() *staticCredentials {
	return &staticCredentials{rev: make(map[string]bool), user: make(map[string]string)}
}

func (c *staticCredentials) GetCredential(_ context.Context, _ string, credentialID string) (*devicebinding.Credential, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	status := devicebinding.CredentialStatusActive
	if c.rev[credentialID] {
		status = devicebinding.CredentialStatusRevoked
	}
	return &devicebinding.Credential{ID: credentialID, UserID: c.user[credentialID], Status: status}, nil
}

func TestMain(m *testing.M) {
	ctx := context.Background()

	if url := os.Getenv("ZITADEL_TEST_POSTGRES_URL"); url != "" {
		connector, err := postgres.DecodeConfig(url)
		if err != nil {
			log.Printf("decode postgres url: %v", err)
			os.Exit(m.Run())
		}
		pool, err := connector.Connect(ctx)
		if err != nil {
			log.Printf("connect postgres: %v", err)
			os.Exit(m.Run())
		}
		pgPool = pool.(database.PoolTest)
		pgAvailable = true
		os.Exit(m.Run())
	}

	connector, stop, err := embedded.StartEmbedded()
	if err != nil {
		log.Printf("embedded postgres unavailable, skipping pgstore tests: %v", err)
		os.Exit(m.Run())
	}
	pgStop = stop
	pool, err := connector.Connect(ctx)
	if err != nil {
		log.Printf("connect embedded postgres: %v", err)
		stop()
		os.Exit(m.Run())
	}
	pgPool = pool.(database.PoolTest)
	if err := pgPool.MigrateTest(ctx); err != nil {
		log.Printf("migrate embedded postgres: %v", err)
		pgPool.Close(ctx)
		stop()
		os.Exit(m.Run())
	}
	pgAvailable = true
	code := m.Run()
	_ = pgPool.Close(ctx)
	if pgStop != nil {
		pgStop()
	}
	os.Exit(code)
}

func skipIfNoPG(t *testing.T) database.PoolTest {
	t.Helper()
	if !pgAvailable || pgPool == nil {
		t.Skip("Postgres test database not available")
	}
	return pgPool
}

func newPGService(t *testing.T) (*devicebinding.Service, *pgstore.Store, *staticCredentials) {
	t.Helper()
	pool := skipIfNoPG(t)
	store := pgstore.NewStore(pool)
	creds := newStaticCredentials()
	svc := devicebinding.NewService(store,
		devicebinding.WithCredentialLookup(creds),
		devicebinding.WithScanBatchSize(5),
	)
	return svc, store, creds
}

func TestPGStore_MigrationCutoverAndUniqueIndexes(t *testing.T) {
	ctx := t.Context()
	svc, store, creds := newPGService(t)
	creds.user["cred-old"] = "user-pg"
	creds.user["cred-new"] = "user-pg"

	old, err := svc.Bind(ctx, devicebinding.BindCommand{
		InstanceID: testInstance, UserID: "user-pg", Fingerprint: "fp-pg-old", CredentialID: "cred-old",
	})
	require.NoError(t, err)
	require.Equal(t, devicebinding.StateActive, old.Binding.State)

	started, err := svc.Bind(ctx, devicebinding.BindCommand{
		InstanceID: testInstance, UserID: "user-pg", Fingerprint: "fp-pg-new", CredentialID: "cred-new",
	})
	require.NoError(t, err)
	require.NotNil(t, started.Migration)
	pair := started.Migration

	// Rows are persisted with the required tuple and migration linkage.
	persistedOld, err := store.Get(ctx, testInstance, pair.Old.ID)
	require.NoError(t, err)
	assert.Equal(t, pair.ID, persistedOld.MigrationID)
	assert.Equal(t, devicebinding.RoleOld, persistedOld.MigrationRole)
	assert.Equal(t, devicebinding.StateOldPendingUnbind, persistedOld.State)
	assert.False(t, persistedOld.EffectiveAt.IsZero())

	confirmed, err := svc.ConfirmMigration(ctx, devicebinding.ConfirmCommand{
		InstanceID: testInstance, MigrationID: pair.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateUnbound, confirmed.Old.State)
	assert.Equal(t, devicebinding.StateActive, confirmed.New.State)

	activeUser, err := store.GetActiveByUser(ctx, testInstance, "user-pg")
	require.NoError(t, err)
	assert.Equal(t, pair.New.ID, activeUser.ID)
	activeCred, err := store.GetActiveByCredential(ctx, testInstance, "cred-new")
	require.NoError(t, err)
	assert.Equal(t, pair.New.ID, activeCred.ID)

	// Storage-level invariant: a second active binding for the same credential
	// is rejected by the partial unique index and mapped to the sentinel.
	duplicateCred := &devicebinding.Binding{
		ID: "pg-dup-cred", InstanceID: testInstance, Fingerprint: "fp-dup-cred",
		UserID: "user-other", CredentialID: "cred-new", State: devicebinding.StateActive,
		EffectiveAt: time.Now().UTC(), Version: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	err = store.Insert(ctx, duplicateCred)
	require.ErrorIs(t, err, devicebinding.ErrCredentialActive)

	// Same user cannot have two active bindings.
	duplicateUser := &devicebinding.Binding{
		ID: "pg-dup-user", InstanceID: testInstance, Fingerprint: "fp-dup-user",
		UserID: "user-pg", CredentialID: "cred-other", State: devicebinding.StateActive,
		EffectiveAt: time.Now().UTC(), Version: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	err = store.Insert(ctx, duplicateUser)
	require.ErrorIs(t, err, devicebinding.ErrUserActiveBinding)

	// Same live fingerprint cannot be bound twice.
	duplicateFP := &devicebinding.Binding{
		ID: "pg-dup-fp", InstanceID: testInstance, Fingerprint: "fp-pg-new",
		UserID: "user-pg", CredentialID: "cred-fp-other", State: devicebinding.StateNewPendingConfirm,
		EffectiveAt: time.Now().UTC(), Version: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	err = store.Insert(ctx, duplicateFP)
	require.ErrorIs(t, err, devicebinding.ErrFingerprintBound)
}

func TestPGStore_ConcurrentUnbindEdge(t *testing.T) {
	ctx := t.Context()
	svc, _, creds := newPGService(t)
	creds.user["cred-cold"] = "user-conc"
	creds.user["cred-cnew"] = "user-conc"

	_, err := svc.Bind(ctx, devicebinding.BindCommand{
		InstanceID: testInstance, UserID: "user-conc", Fingerprint: "fp-conc-old", CredentialID: "cred-cold",
	})
	require.NoError(t, err)
	started, err := svc.Bind(ctx, devicebinding.BindCommand{
		InstanceID: testInstance, UserID: "user-conc", Fingerprint: "fp-conc-new", CredentialID: "cred-cnew",
	})
	require.NoError(t, err)

	// Concurrent actor unbinds the old side before confirmation.
	_, err = svc.Unbind(ctx, devicebinding.UnbindCommand{
		InstanceID: testInstance, BindingID: started.Migration.Old.ID,
	})
	require.NoError(t, err)

	confirmed, err := svc.ConfirmMigration(ctx, devicebinding.ConfirmCommand{
		InstanceID: testInstance, MigrationID: started.Migration.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, devicebinding.StateUnbound, confirmed.Old.State)
	assert.Equal(t, devicebinding.StateActive, confirmed.New.State)
}

func TestPGStore_RevokedCredentialBlocksConfirmation(t *testing.T) {
	ctx := t.Context()
	svc, store, creds := newPGService(t)
	creds.user["cred-roid-old"] = "user-rev"
	creds.user["cred-roid-new"] = "user-rev"

	_, err := svc.Bind(ctx, devicebinding.BindCommand{
		InstanceID: testInstance, UserID: "user-rev", Fingerprint: "fp-rev-old", CredentialID: "cred-roid-old",
	})
	require.NoError(t, err)
	started, err := svc.Bind(ctx, devicebinding.BindCommand{
		InstanceID: testInstance, UserID: "user-rev", Fingerprint: "fp-rev-new", CredentialID: "cred-roid-new",
	})
	require.NoError(t, err)

	creds.mu.Lock()
	creds.rev["cred-roid-new"] = true
	creds.mu.Unlock()

	_, err = svc.ConfirmMigration(ctx, devicebinding.ConfirmCommand{
		InstanceID: testInstance, MigrationID: started.Migration.ID,
	})
	require.ErrorIs(t, err, devicebinding.ErrCredentialRevoked)

	rows, err := store.ListByMigration(ctx, testInstance, started.Migration.ID)
	require.NoError(t, err)
	byRole := map[string]devicebinding.State{}
	for _, row := range rows {
		byRole[row.MigrationRole] = row.State
	}
	assert.Equal(t, devicebinding.StateActive, byRole[devicebinding.RoleOld])
	assert.Equal(t, devicebinding.StateRevoked, byRole[devicebinding.RoleNew])
}

func TestPGStore_CursorScanPaging(t *testing.T) {
	ctx := t.Context()
	_, store, _ := newPGService(t)

	const total = 23
	base := time.Now().UTC()
	for i := 0; i < total; i++ {
		binding := &devicebinding.Binding{
			ID: fmt.Sprintf("pg-scan-%02d", i), InstanceID: testInstance,
			Fingerprint: fmt.Sprintf("pg-fp-%02d", i), UserID: fmt.Sprintf("pg-user-%02d", i),
			CredentialID: fmt.Sprintf("pg-cred-%02d", i), State: devicebinding.StateActive,
			EffectiveAt: base.Add(time.Duration(i) * time.Second), Version: 1,
			CreatedAt: base, UpdatedAt: base,
		}
		require.NoError(t, store.Insert(ctx, binding))
	}

	// The service scanner pages with batch size 5 and walks every row.
	svc := devicebinding.NewService(store, devicebinding.WithScanBatchSize(5))
	report, err := svc.ScanMigrations(ctx, testInstance)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, report.Scanned, total)

	// Direct cursor walk returns the inserted rows in key order without gaps.
	var collected []string
	cursor := devicebinding.Cursor{}
	for {
		page, next, err := store.ListByCursor(ctx, testInstance, cursor, 7)
		require.NoError(t, err)
		for _, b := range page {
			collected = append(collected, b.ID)
		}
		if next.ID == "" {
			break
		}
		cursor = next
	}
	assert.Contains(t, collected, "pg-scan-00")
	assert.Contains(t, collected, "pg-scan-22")
	assert.GreaterOrEqual(t, len(collected), total)
}
