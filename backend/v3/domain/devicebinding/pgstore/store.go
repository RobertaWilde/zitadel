// Package pgstore provides the Postgres implementation of the
// devicebinding.Repository port.
//
// It uses the ZITADEL v3 database abstraction and the `zitadel.device_bindings`
// table created by migration 019. All state transitions use optimistic version
// CAS; the partial unique indexes enforce the one-active-binding invariants
// at the storage layer.
package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
	"github.com/zitadel/zitadel/backend/v3/storage/database"
)

const tableName = "zitadel.device_bindings"

// SelectColumns is the canonical column list; state is cast to text so it can
// be scanned into a string and parsed by devicebinding.ParseState.
const SelectColumns = `
	id, instance_id, fingerprint, user_id, credential_id,
	state::text AS state, effective_at, migration_id, migration_role,
	version, reason, created_at, updated_at`

// Store implements [devicebinding.Store] over a [database.Pool].
type Store struct {
	pool database.Pool
}

// NewStore creates a Postgres device binding store.
func NewStore(pool database.Pool) *Store {
	return &Store{pool: pool}
}

var _ devicebinding.Store = (*Store)(nil)

// WithTransaction implements [devicebinding.Store].
func (s *Store) WithTransaction(ctx context.Context, fn func(tx devicebinding.Repository) error) error {
	tx, err := s.pool.Begin(ctx, nil)
	if err != nil {
		return err
	}
	repo := &repository{exec: tx}
	return tx.End(ctx, fn(repo))
}

// Insert implements [devicebinding.Repository].
func (s *Store) Insert(ctx context.Context, binding *devicebinding.Binding) error {
	return (&repository{exec: s.pool}).Insert(ctx, binding)
}

// Get implements [devicebinding.Repository].
func (s *Store) Get(ctx context.Context, instanceID, id string) (*devicebinding.Binding, error) {
	return (&repository{exec: s.pool}).Get(ctx, instanceID, id)
}

// GetActiveByUser implements [devicebinding.Repository].
func (s *Store) GetActiveByUser(ctx context.Context, instanceID, userID string) (*devicebinding.Binding, error) {
	return (&repository{exec: s.pool}).GetActiveByUser(ctx, instanceID, userID)
}

// GetActiveByCredential implements [devicebinding.Repository].
func (s *Store) GetActiveByCredential(ctx context.Context, instanceID, credentialID string) (*devicebinding.Binding, error) {
	return (&repository{exec: s.pool}).GetActiveByCredential(ctx, instanceID, credentialID)
}

// FindLiveByFingerprint implements [devicebinding.Repository].
func (s *Store) FindLiveByFingerprint(ctx context.Context, instanceID, fingerprint string) (*devicebinding.Binding, error) {
	return (&repository{exec: s.pool}).FindLiveByFingerprint(ctx, instanceID, fingerprint)
}

// FindMigrationByUser implements [devicebinding.Repository].
func (s *Store) FindMigrationByUser(ctx context.Context, instanceID, userID string) ([]*devicebinding.Binding, error) {
	return (&repository{exec: s.pool}).FindMigrationByUser(ctx, instanceID, userID)
}

// ListByMigration implements [devicebinding.Repository].
func (s *Store) ListByMigration(ctx context.Context, instanceID, migrationID string) ([]*devicebinding.Binding, error) {
	return (&repository{exec: s.pool}).ListByMigration(ctx, instanceID, migrationID)
}

// ListByCredential implements [devicebinding.Repository].
func (s *Store) ListByCredential(ctx context.Context, instanceID, credentialID string) ([]*devicebinding.Binding, error) {
	return (&repository{exec: s.pool}).ListByCredential(ctx, instanceID, credentialID)
}

// CAS implements [devicebinding.Repository].
func (s *Store) CAS(ctx context.Context, instanceID, id string, expectVersion int64, fromStates []devicebinding.State, to devicebinding.State, effectiveAt time.Time, reason string) (*devicebinding.Binding, int64, error) {
	return (&repository{exec: s.pool}).CAS(ctx, instanceID, id, expectVersion, fromStates, to, effectiveAt, reason)
}

// AttachMigration implements [devicebinding.Repository].
func (s *Store) AttachMigration(ctx context.Context, instanceID, id, migrationID, role string) error {
	return (&repository{exec: s.pool}).AttachMigration(ctx, instanceID, id, migrationID, role)
}

// ListByCursor implements [devicebinding.Repository].
func (s *Store) ListByCursor(ctx context.Context, instanceID string, cursor devicebinding.Cursor, limit int) ([]*devicebinding.Binding, devicebinding.Cursor, error) {
	return (&repository{exec: s.pool}).ListByCursor(ctx, instanceID, cursor, limit)
}

// repository is bound to a QueryExecutor (pool or transaction).
type repository struct {
	exec database.QueryExecutor
}

func (r *repository) Insert(ctx context.Context, binding *devicebinding.Binding) error {
	if err := binding.Validate(); err != nil {
		return err
	}
	_, err := r.exec.Exec(ctx, `
INSERT INTO `+tableName+` (
	id, instance_id, fingerprint, user_id, credential_id, state,
	effective_at, migration_id, migration_role, version, reason, created_at, updated_at
) VALUES (
	$1, $2, $3, $4, $5, $6::zitadel.device_binding_state,
	$7, $8, $9, $10, $11, $12, $13
)`,
		binding.ID, binding.InstanceID, binding.Fingerprint, binding.UserID, binding.CredentialID,
		binding.State.String(), binding.EffectiveAt, binding.MigrationID, binding.MigrationRole,
		binding.Version, binding.Reason, binding.CreatedAt, binding.UpdatedAt,
	)
	if err != nil {
		return mapStoreError(err)
	}
	return nil
}

func (r *repository) Get(ctx context.Context, instanceID, id string) (*devicebinding.Binding, error) {
	row := r.exec.QueryRow(ctx, `SELECT `+SelectColumns+` FROM `+tableName+` WHERE instance_id = $1 AND id = $2`,
		instanceID, id)
	binding, err := scanBinding(row)
	if err != nil {
		return nil, mapNotFound(err, instanceID+"/"+id)
	}
	return binding, nil
}

func (r *repository) GetActiveByUser(ctx context.Context, instanceID, userID string) (*devicebinding.Binding, error) {
	row := r.exec.QueryRow(ctx, `SELECT `+SelectColumns+` FROM `+tableName+`
		WHERE instance_id = $1 AND user_id = $2 AND state = 'active'`,
		instanceID, userID)
	binding, err := scanBinding(row)
	if err != nil {
		return nil, mapNotFound(err, "active binding for user "+userID)
	}
	return binding, nil
}

func (r *repository) GetActiveByCredential(ctx context.Context, instanceID, credentialID string) (*devicebinding.Binding, error) {
	row := r.exec.QueryRow(ctx, `SELECT `+SelectColumns+` FROM `+tableName+`
		WHERE instance_id = $1 AND credential_id = $2 AND state = 'active'`,
		instanceID, credentialID)
	binding, err := scanBinding(row)
	if err != nil {
		return nil, mapNotFound(err, "active binding for credential "+credentialID)
	}
	return binding, nil
}

func (r *repository) FindLiveByFingerprint(ctx context.Context, instanceID, fingerprint string) (*devicebinding.Binding, error) {
	row := r.exec.QueryRow(ctx, `SELECT `+SelectColumns+` FROM `+tableName+`
		WHERE instance_id = $1 AND fingerprint = $2
		  AND state IN ('active', 'old_pending_unbind', 'new_pending_confirm', 'dual_conflict')
		ORDER BY updated_at DESC
		LIMIT 1`,
		instanceID, fingerprint)
	binding, err := scanBinding(row)
	if err != nil {
		return nil, mapNotFound(err, "fingerprint "+fingerprint)
	}
	return binding, nil
}

func (r *repository) FindMigrationByUser(ctx context.Context, instanceID, userID string) ([]*devicebinding.Binding, error) {
	return r.collect(ctx, `SELECT `+SelectColumns+` FROM `+tableName+`
		WHERE instance_id = $1 AND user_id = $2 AND migration_id <> ''
		  AND state IN ('old_pending_unbind', 'new_pending_confirm', 'dual_conflict')
		ORDER BY created_at ASC`, instanceID, userID)
}

func (r *repository) ListByMigration(ctx context.Context, instanceID, migrationID string) ([]*devicebinding.Binding, error) {
	return r.collect(ctx, `SELECT `+SelectColumns+` FROM `+tableName+`
		WHERE instance_id = $1 AND migration_id = $2
		ORDER BY migration_role ASC, created_at ASC`, instanceID, migrationID)
}

func (r *repository) ListByCredential(ctx context.Context, instanceID, credentialID string) ([]*devicebinding.Binding, error) {
	return r.collect(ctx, `SELECT `+SelectColumns+` FROM `+tableName+`
		WHERE instance_id = $1 AND credential_id = $2
		ORDER BY created_at ASC`, instanceID, credentialID)
}

func (r *repository) CAS(ctx context.Context, instanceID, id string, expectVersion int64, fromStates []devicebinding.State, to devicebinding.State, effectiveAt time.Time, reason string) (*devicebinding.Binding, int64, error) {
	fromLabels := make([]string, 0, len(fromStates))
	for _, state := range fromStates {
		fromLabels = append(fromLabels, state.String())
	}
	rows, err := r.exec.Query(ctx, `
UPDATE `+tableName+` SET
	state = $5::zitadel.device_binding_state,
	effective_at = $6,
	reason = $7,
	version = version + 1,
	updated_at = $6
WHERE instance_id = $1 AND id = $2 AND version = $3
  AND state::text = ANY($4::text[])
RETURNING `+SelectColumns,
		instanceID, id, expectVersion, fromLabels, to.String(), effectiveAt, reason,
	)
	if err != nil {
		return nil, 0, mapStoreError(err)
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, 0, nil // CAS miss: version/state no longer matches
	}
	binding, err := scanBinding(rows)
	if err != nil {
		return nil, 0, mapStoreError(err)
	}
	return binding, 1, nil
}

func (r *repository) AttachMigration(ctx context.Context, instanceID, id, migrationID, role string) error {
	affected, err := r.exec.Exec(ctx, `
UPDATE `+tableName+` SET migration_id = $3, migration_role = $4
WHERE instance_id = $1 AND id = $2`,
		instanceID, id, migrationID, role)
	if err != nil {
		return mapStoreError(err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: %s/%s", devicebinding.ErrBindingNotFound, instanceID, id)
	}
	return nil
}

func (r *repository) ListByCursor(ctx context.Context, instanceID string, cursor devicebinding.Cursor, limit int) ([]*devicebinding.Binding, devicebinding.Cursor, error) {
	if limit <= 0 {
		limit = 1000
	}
	var (
		stmt string
		args []any
	)
	if cursor.ID == "" && cursor.EffectiveAt.IsZero() {
		stmt = `SELECT ` + SelectColumns + ` FROM ` + tableName + `
			WHERE instance_id = $1
			ORDER BY effective_at ASC, id ASC
			LIMIT $2`
		args = []any{instanceID, limit}
	} else {
		stmt = `SELECT ` + SelectColumns + ` FROM ` + tableName + `
			WHERE instance_id = $1 AND (effective_at, id) > ($3::TIMESTAMPTZ, $4::TEXT)
			ORDER BY effective_at ASC, id ASC
			LIMIT $2`
		args = []any{instanceID, limit, cursor.EffectiveAt, cursor.ID}
	}
	page, err := r.collect(ctx, stmt, args...)
	if err != nil {
		return nil, devicebinding.Cursor{}, err
	}
	next := devicebinding.Cursor{}
	if len(page) == limit && len(page) > 0 {
		last := page[len(page)-1]
		next = devicebinding.Cursor{EffectiveAt: last.EffectiveAt, ID: last.ID}
	}
	return page, next, nil
}

func (r *repository) collect(ctx context.Context, stmt string, args ...any) ([]*devicebinding.Binding, error) {
	rows, err := r.exec.Query(ctx, stmt, args...)
	if err != nil {
		return nil, mapStoreError(err)
	}
	defer rows.Close()
	var bindings []*devicebinding.Binding
	for rows.Next() {
		binding, err := scanBinding(rows)
		if err != nil {
			return nil, mapStoreError(err)
		}
		bindings = append(bindings, binding)
	}
	if err := rows.Err(); err != nil {
		return nil, mapStoreError(err)
	}
	return bindings, nil
}

func scanBinding(scanner database.Scanner) (*devicebinding.Binding, error) {
	var binding devicebinding.Binding
	var stateLabel string
	if err := scanner.Scan(
		&binding.ID, &binding.InstanceID, &binding.Fingerprint, &binding.UserID,
		&binding.CredentialID, &stateLabel, &binding.EffectiveAt, &binding.MigrationID,
		&binding.MigrationRole, &binding.Version, &binding.Reason,
		&binding.CreatedAt, &binding.UpdatedAt,
	); err != nil {
		return nil, err
	}
	state, err := devicebinding.ParseState(stateLabel)
	if err != nil {
		return nil, err
	}
	binding.State = state
	return &binding, nil
}

func mapNotFound(err error, context string) error {
	var noRow *database.NoRowFoundError
	if errors.As(err, &noRow) {
		return fmt.Errorf("%w: %s", devicebinding.ErrBindingNotFound, context)
	}
	return err
}

// mapStoreError translates Postgres integrity errors into the package
// sentinels so the service state machine can branch on them.
func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		switch pgErr.ConstraintName {
		case "ux_device_bindings_active_credential":
			return fmt.Errorf("%w: credential uniqueness violation (%s)", devicebinding.ErrCredentialActive, pgErr.ConstraintName)
		case "ux_device_bindings_active_user":
			return fmt.Errorf("%w: user uniqueness violation (%s)", devicebinding.ErrUserActiveBinding, pgErr.ConstraintName)
		case "ux_device_bindings_live_fingerprint":
			return fmt.Errorf("%w: fingerprint uniqueness violation (%s)", devicebinding.ErrFingerprintBound, pgErr.ConstraintName)
		}
	}
	var noRow *database.NoRowFoundError
	if errors.As(err, &noRow) {
		return fmt.Errorf("%w: %v", devicebinding.ErrBindingNotFound, err)
	}
	return err
}
