package devicebinding_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
)

const testInstance = "inst-test"

// testClock is a controllable clock.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeCredentials is an in-memory CredentialLookup. Missing entries are
// reported as NotFound; entries can be flipped to revoked.
type fakeCredentials struct {
	mu    sync.Mutex
	creds map[string]*devicebinding.Credential
}

func newFakeCredentials() *fakeCredentials {
	return &fakeCredentials{creds: make(map[string]*devicebinding.Credential)}
}

func credentialKey(instanceID, credentialID string) string {
	return instanceID + "/" + credentialID
}

func (f *fakeCredentials) Put(cred *devicebinding.Credential) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cred.InstanceID == "" {
		cred.InstanceID = testInstance
	}
	f.creds[credentialKey(cred.InstanceID, cred.ID)] = cred
}

func (f *fakeCredentials) SetRevoked(credentialID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cred, ok := f.creds[credentialKey(testInstance, credentialID)]; ok {
		cred.Status = devicebinding.CredentialStatusRevoked
	}
}

func (f *fakeCredentials) GetCredential(_ context.Context, instanceID, credentialID string) (*devicebinding.Credential, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cred, ok := f.creds[credentialKey(instanceID, credentialID)]
	if !ok {
		return nil, fmt.Errorf("credential %s not found", credentialID)
	}
	return cred, nil
}

// testEnv bundles the service and its dependencies.
type testEnv struct {
	t     *testing.T
	store *devicebinding.MemoryStore
	creds *fakeCredentials
	clock *testClock
	svc   *devicebinding.Service
	idSeq atomic.Int64
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clock := newTestClock()
	store := devicebinding.NewMemoryStore()
	creds := newFakeCredentials()
	env := &testEnv{t: t, store: store, creds: creds, clock: clock}
	env.svc = devicebinding.NewService(store,
		devicebinding.WithClock(clock.Now),
		devicebinding.WithCredentialLookup(creds),
		devicebinding.WithIDGenerator(func(prefix string) string {
			return fmt.Sprintf("%s-%d", prefix, env.idSeq.Add(1))
		}),
		devicebinding.WithScanBatchSize(2),
		devicebinding.WithStaleMigrationThreshold(24*time.Hour),
	)
	return env
}

func (e *testEnv) activeCredential(id, userID string) {
	e.creds.Put(&devicebinding.Credential{
		InstanceID: testInstance,
		ID:         id,
		UserID:     userID,
		Status:     devicebinding.CredentialStatusActive,
	})
}

func (e *testEnv) bind(userID, fingerprint, credentialID string) *devicebinding.BindResult {
	e.t.Helper()
	e.activeCredential(credentialID, userID)
	result, err := e.svc.Bind(e.t.Context(), devicebinding.BindCommand{
		InstanceID:   testInstance,
		UserID:       userID,
		Fingerprint:  fingerprint,
		CredentialID: credentialID,
	})
	require.NoError(e.t, err)
	return result
}
