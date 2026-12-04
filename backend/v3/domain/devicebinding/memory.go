package devicebinding

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// MemoryStore is an in-memory [Store] used by unit tests, benchmarks and
// local tooling. It enforces the same uniqueness and CAS semantics as the
// Postgres repository and is safe for concurrent use.
type MemoryStore struct {
	mu         sync.Mutex
	rows       map[string]*Binding
	activeCred map[string]*Binding
	activeUser map[string]*Binding
	liveFP     map[string]*Binding
	sorted     []*Binding
	dirty      bool
}

// NewMemoryStore creates an empty in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		rows:       make(map[string]*Binding),
		activeCred: make(map[string]*Binding),
		activeUser: make(map[string]*Binding),
		liveFP:     make(map[string]*Binding),
		dirty:      true,
	}
}

func memoryKey(instanceID, id string) string {
	return instanceID + "\x00" + id
}

func activeCredKey(instanceID, credentialID string) string {
	return instanceID + "\x00cred\x00" + credentialID
}

func activeUserKey(instanceID, userID string) string {
	return instanceID + "\x00user\x00" + userID
}

func liveFingerprintKey(instanceID, fingerprint string) string {
	return instanceID + "\x00fp\x00" + fingerprint
}

// indexLocked adds a stored binding to the uniqueness indexes. The caller
// holds mu and has already validated absence of conflicts.
func (m *MemoryStore) indexLocked(b *Binding) {
	if b.State == StateActive {
		m.activeCred[activeCredKey(b.InstanceID, b.CredentialID)] = b
		m.activeUser[activeUserKey(b.InstanceID, b.UserID)] = b
	}
	if isLiveState(b.State) {
		m.liveFP[liveFingerprintKey(b.InstanceID, b.Fingerprint)] = b
	}
}

// reindexAfterCASLocked reconciles uniqueness indexes after a state change.
func (m *MemoryStore) reindexAfterCASLocked(b *Binding, previousState State) {
	credKey := activeCredKey(b.InstanceID, b.CredentialID)
	userKey := activeUserKey(b.InstanceID, b.UserID)
	fpKey := liveFingerprintKey(b.InstanceID, b.Fingerprint)

	if previousState == StateActive && b.State != StateActive {
		if m.activeCred[credKey] == b {
			delete(m.activeCred, credKey)
		}
		if m.activeUser[userKey] == b {
			delete(m.activeUser, userKey)
		}
	}
	if b.State == StateActive {
		m.activeCred[credKey] = b
		m.activeUser[userKey] = b
	}
	if isLiveState(previousState) && !isLiveState(b.State) {
		if m.liveFP[fpKey] == b {
			delete(m.liveFP, fpKey)
		}
	}
	if isLiveState(b.State) {
		m.liveFP[fpKey] = b
	}
}

// WithTransaction runs fn while holding the store write lock, so the sequence
// of repository calls inside fn is atomic with respect to other store users.
func (m *MemoryStore) WithTransaction(_ context.Context, fn func(tx Repository) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tx := &memoryTx{store: m}
	return fn(tx)
}

type memoryTx struct {
	store *MemoryStore
}

func (t *memoryTx) Insert(ctx context.Context, b *Binding) error {
	return t.store.insertLocked(b)
}

func (t *memoryTx) Get(ctx context.Context, instanceID, id string) (*Binding, error) {
	return t.store.getLocked(instanceID, id)
}

func (t *memoryTx) GetActiveByUser(ctx context.Context, instanceID, userID string) (*Binding, error) {
	return t.store.getActiveByUserLocked(instanceID, userID)
}

func (t *memoryTx) GetActiveByCredential(ctx context.Context, instanceID, credentialID string) (*Binding, error) {
	return t.store.getActiveByCredentialLocked(instanceID, credentialID)
}

func (t *memoryTx) FindLiveByFingerprint(ctx context.Context, instanceID, fingerprint string) (*Binding, error) {
	return t.store.findLiveByFingerprintLocked(instanceID, fingerprint)
}

func (t *memoryTx) FindMigrationByUser(ctx context.Context, instanceID, userID string) ([]*Binding, error) {
	return t.store.findMigrationByUserLocked(instanceID, userID)
}

func (t *memoryTx) ListByMigration(ctx context.Context, instanceID, migrationID string) ([]*Binding, error) {
	return t.store.listByMigrationLocked(instanceID, migrationID)
}

func (t *memoryTx) ListByCredential(ctx context.Context, instanceID, credentialID string) ([]*Binding, error) {
	return t.store.listByCredentialLocked(instanceID, credentialID)
}

func (t *memoryTx) CAS(ctx context.Context, instanceID, id string, expectVersion int64, fromStates []State, to State, effectiveAt time.Time, reason string) (*Binding, int64, error) {
	return t.store.casLocked(instanceID, id, expectVersion, fromStates, to, effectiveAt, reason)
}

func (t *memoryTx) AttachMigration(ctx context.Context, instanceID, id, migrationID, role string) error {
	return t.store.attachMigrationLocked(instanceID, id, migrationID, role)
}

func (t *memoryTx) ListByCursor(ctx context.Context, instanceID string, cursor Cursor, limit int) ([]*Binding, Cursor, error) {
	return t.store.listByCursorLocked(instanceID, cursor, limit)
}

// Insert implements [Repository].
func (m *MemoryStore) Insert(_ context.Context, b *Binding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.insertLocked(b)
}

func (m *MemoryStore) insertLocked(b *Binding) error {
	if err := b.Validate(); err != nil {
		return err
	}
	key := memoryKey(b.InstanceID, b.ID)
	if _, exists := m.rows[key]; exists {
		return fmt.Errorf("%w: id %s", ErrInvalidBinding, b.ID)
	}
	if b.State == StateActive {
		if existing := m.activeCred[activeCredKey(b.InstanceID, b.CredentialID)]; existing != nil {
			return fmt.Errorf("%w: credential %s already bound by %s", ErrCredentialActive, b.CredentialID, existing.ID)
		}
		if existing := m.activeUser[activeUserKey(b.InstanceID, b.UserID)]; existing != nil {
			return fmt.Errorf("%w: user %s already bound by %s", ErrUserActiveBinding, b.UserID, existing.ID)
		}
	}
	if isLiveState(b.State) {
		if existing := m.liveFP[liveFingerprintKey(b.InstanceID, b.Fingerprint)]; existing != nil {
			return fmt.Errorf("%w: fingerprint %s already bound by %s", ErrFingerprintBound, b.Fingerprint, existing.ID)
		}
	}
	stored := b.Clone()
	m.rows[key] = stored
	m.indexLocked(stored)
	m.dirty = true
	return nil
}

// Get implements [Repository].
func (m *MemoryStore) Get(_ context.Context, instanceID, id string) (*Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getLocked(instanceID, id)
}

func (m *MemoryStore) getLocked(instanceID, id string) (*Binding, error) {
	b, ok := m.rows[memoryKey(instanceID, id)]
	if !ok {
		return nil, fmt.Errorf("%w: %s/%s", ErrBindingNotFound, instanceID, id)
	}
	return b.Clone(), nil
}

// GetActiveByUser implements [Repository].
func (m *MemoryStore) GetActiveByUser(_ context.Context, instanceID, userID string) (*Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getActiveByUserLocked(instanceID, userID)
}

func (m *MemoryStore) getActiveByUserLocked(instanceID, userID string) (*Binding, error) {
	found := m.activeUser[activeUserKey(instanceID, userID)]
	if found == nil {
		return nil, fmt.Errorf("%w: active binding for user %s", ErrBindingNotFound, userID)
	}
	return found.Clone(), nil
}

// GetActiveByCredential implements [Repository].
func (m *MemoryStore) GetActiveByCredential(_ context.Context, instanceID, credentialID string) (*Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getActiveByCredentialLocked(instanceID, credentialID)
}

func (m *MemoryStore) getActiveByCredentialLocked(instanceID, credentialID string) (*Binding, error) {
	found := m.activeCred[activeCredKey(instanceID, credentialID)]
	if found == nil {
		return nil, fmt.Errorf("%w: active binding for credential %s", ErrBindingNotFound, credentialID)
	}
	return found.Clone(), nil
}

// FindLiveByFingerprint implements [Repository].
func (m *MemoryStore) FindLiveByFingerprint(_ context.Context, instanceID, fingerprint string) (*Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.findLiveByFingerprintLocked(instanceID, fingerprint)
}

func (m *MemoryStore) findLiveByFingerprintLocked(instanceID, fingerprint string) (*Binding, error) {
	found := m.liveFP[liveFingerprintKey(instanceID, fingerprint)]
	if found == nil {
		return nil, fmt.Errorf("%w: fingerprint %s", ErrBindingNotFound, fingerprint)
	}
	return found.Clone(), nil
}

// FindMigrationByUser implements [Repository].
func (m *MemoryStore) FindMigrationByUser(_ context.Context, instanceID, userID string) ([]*Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.findMigrationByUserLocked(instanceID, userID)
}

func (m *MemoryStore) findMigrationByUserLocked(instanceID, userID string) ([]*Binding, error) {
	var out []*Binding
	for _, b := range m.rows {
		if b.InstanceID == instanceID && b.UserID == userID && b.MigrationID != "" &&
			(b.State == StateOldPendingUnbind || b.State == StateNewPendingConfirm || b.State == StateDualConflict) {
			out = append(out, b.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// ListByMigration implements [Repository].
func (m *MemoryStore) ListByMigration(_ context.Context, instanceID, migrationID string) ([]*Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listByMigrationLocked(instanceID, migrationID)
}

func (m *MemoryStore) listByMigrationLocked(instanceID, migrationID string) ([]*Binding, error) {
	var out []*Binding
	for _, b := range m.rows {
		if b.InstanceID == instanceID && b.MigrationID == migrationID {
			out = append(out, b.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MigrationRole < out[j].MigrationRole })
	return out, nil
}

// ListByCredential implements [Repository].
func (m *MemoryStore) ListByCredential(_ context.Context, instanceID, credentialID string) ([]*Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listByCredentialLocked(instanceID, credentialID)
}

func (m *MemoryStore) listByCredentialLocked(instanceID, credentialID string) ([]*Binding, error) {
	var out []*Binding
	for _, b := range m.rows {
		if b.InstanceID == instanceID && b.CredentialID == credentialID {
			out = append(out, b.Clone())
		}
	}
	return out, nil
}

// CAS implements [Repository].
func (m *MemoryStore) CAS(_ context.Context, instanceID, id string, expectVersion int64, fromStates []State, to State, effectiveAt time.Time, reason string) (*Binding, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.casLocked(instanceID, id, expectVersion, fromStates, to, effectiveAt, reason)
}

func (m *MemoryStore) casLocked(instanceID, id string, expectVersion int64, fromStates []State, to State, effectiveAt time.Time, reason string) (*Binding, int64, error) {
	stored, ok := m.rows[memoryKey(instanceID, id)]
	if !ok {
		return nil, 0, fmt.Errorf("%w: %s/%s", ErrBindingNotFound, instanceID, id)
	}
	if stored.Version != expectVersion || !stateIn(stored.State, fromStates) {
		return stored.Clone(), 0, nil
	}
	if err := EnsureTransition(stored.State, to); err != nil {
		return nil, 0, err
	}
	previousState := stored.State
	stored.State = to
	stored.EffectiveAt = effectiveAt.UTC()
	stored.Reason = reason
	stored.Version++
	stored.UpdatedAt = effectiveAt.UTC()
	m.reindexAfterCASLocked(stored, previousState)
	m.dirty = true
	return stored.Clone(), 1, nil
}

// AttachMigration implements [Repository].
func (m *MemoryStore) AttachMigration(_ context.Context, instanceID, id, migrationID, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.attachMigrationLocked(instanceID, id, migrationID, role)
}

func (m *MemoryStore) attachMigrationLocked(instanceID, id, migrationID, role string) error {
	if role != RoleOld && role != RoleNew {
		return fmt.Errorf("%w: invalid migration role %q", ErrInvalidBinding, role)
	}
	stored, ok := m.rows[memoryKey(instanceID, id)]
	if !ok {
		return fmt.Errorf("%w: %s/%s", ErrBindingNotFound, instanceID, id)
	}
	stored.MigrationID = migrationID
	stored.MigrationRole = role
	m.dirty = true
	return nil
}

// ListByCursor implements [Repository].
func (m *MemoryStore) ListByCursor(_ context.Context, instanceID string, cursor Cursor, limit int) ([]*Binding, Cursor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listByCursorLocked(instanceID, cursor, limit)
}

func (m *MemoryStore) listByCursorLocked(instanceID string, cursor Cursor, limit int) ([]*Binding, Cursor, error) {
	if limit <= 0 {
		limit = 1000
	}
	ordered := m.sortedAllLocked()
	start := 0
	if cursor.ID != "" || !cursor.EffectiveAt.IsZero() {
		start = sort.Search(len(ordered), func(i int) bool {
			return cursorKey(ordered[i]).compare(cursor) > 0
		})
	}
	out := make([]*Binding, 0, limit)
	var lastKey Cursor
	hasMore := false
	for i := start; i < len(ordered); i++ {
		binding := ordered[i]
		if binding.InstanceID != instanceID {
			continue
		}
		if len(out) < limit {
			out = append(out, binding.Clone())
			lastKey = cursorKey(binding)
			continue
		}
		// One more matching row proves a next page exists.
		hasMore = true
		break
	}
	next := Cursor{}
	if hasMore && len(out) > 0 {
		next = lastKey
	}
	return out, next, nil
}

// sortedAllLocked returns all bindings ordered by (effective_at, id),
// rebuilding the cached view after mutations. Pagination filters by instance
// while scanning the ordered view, matching the Postgres keyset query.
func (m *MemoryStore) sortedAllLocked() []*Binding {
	if m.dirty || m.sorted == nil {
		m.sorted = make([]*Binding, 0, len(m.rows))
		for _, b := range m.rows {
			m.sorted = append(m.sorted, b)
		}
		sort.Slice(m.sorted, func(i, j int) bool {
			return cursorKey(m.sorted[i]).compare(Cursor{EffectiveAt: m.sorted[j].EffectiveAt, ID: m.sorted[j].ID}) < 0
		})
		m.dirty = false
	}
	return m.sorted
}

func cursorKey(b *Binding) Cursor {
	return Cursor{EffectiveAt: b.EffectiveAt, ID: b.ID}
}

func (c Cursor) compare(other Cursor) int {
	if c.EffectiveAt.Before(other.EffectiveAt) {
		return -1
	}
	if c.EffectiveAt.After(other.EffectiveAt) {
		return 1
	}
	return strings.Compare(c.ID, other.ID)
}

func isLiveState(s State) bool {
	switch s {
	case StateActive, StateOldPendingUnbind, StateNewPendingConfirm, StateDualConflict:
		return true
	default:
		return false
	}
}

func stateIn(s State, states []State) bool {
	for _, candidate := range states {
		if s == candidate {
			return true
		}
	}
	return false
}

// Count returns the number of stored rows (test helper).
func (m *MemoryStore) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.rows)
}

// Seed inserts bindings bypassing uniqueness validation. It is intended for
// tests that simulate legacy/double-bound data which predates the indexes.
func (m *MemoryStore) Seed(bindings ...*Binding) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range bindings {
		m.rows[memoryKey(b.InstanceID, b.ID)] = b.Clone()
	}
	m.dirty = true
}
