package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
	bolt "go.etcd.io/bbolt"
)

var (
	bucketUsers           = []byte("users")
	bucketUsersByUsername = []byte("users_by_username")
	bucketUsersByOIDC     = []byte("users_by_oidc")
	bucketWorkspaces      = []byte("workspaces")
	bucketWorkspacesSlug  = []byte("workspaces_by_slug")
	bucketMemberships     = []byte("memberships")
	bucketTokens          = []byte("tokens")
	bucketTokensByHash    = []byte("tokens_by_hash")
	bucketEnvVars         = []byte("env_vars")
	bucketCollections     = []byte("collections")
	bucketConnections     = []byte("connections")
)

var placeholderExtractRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_]+)\s*\}\}`)

// BoltStore implements domain.ManagementStore (and domain.WorkspaceStore) backed by go.etcd.io/bbolt,
// envelope-encrypted secrets via Vault, and append-only JSONL audit logging.
type BoltStore struct {
	db        *bolt.DB
	vaultMu   sync.RWMutex
	vault     *Vault
	audit     *AuditLogger
	ownsAudit bool
}

var (
	_ domain.WorkspaceStore  = (*BoltStore)(nil)
	_ domain.ManagementStore = (*BoltStore)(nil)
)

// NewBoltStore opens a bbolt-backed WorkspaceStore at dbPath.
// vault must be non-nil (enforcing validated 32-byte HTTLI_MASTER_KEY).
// If audit is nil, an AuditLogger is opened at dbPath + ".audit.jsonl".
func NewBoltStore(dbPath string, vault *Vault, audit *AuditLogger) (*BoltStore, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("%w: database path is required", domain.ErrValidation)
	}
	if vault == nil {
		return nil, ErrInvalidMasterKey
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}

	db, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open bbolt db: %w", err)
	}

	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{
			bucketUsers,
			bucketUsersByUsername,
			bucketUsersByOIDC,
			bucketWorkspaces,
			bucketWorkspacesSlug,
			bucketMemberships,
			bucketTokens,
			bucketTokensByHash,
			bucketEnvVars,
			bucketCollections,
			bucketConnections,
		} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init buckets: %w", err)
	}

	ownsAudit := false
	if audit == nil {
		audit, err = NewAuditLogger(dbPath + ".audit.jsonl")
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		ownsAudit = true
	}

	return &BoltStore{
		db:        db,
		vault:     vault,
		audit:     audit,
		ownsAudit: ownsAudit,
	}, nil
}

// Vault returns the underlying envelope encryption Vault.
func (s *BoltStore) Vault() *Vault {
	s.vaultMu.RLock()
	defer s.vaultMu.RUnlock()
	return s.vault
}

// AuditLogger returns the underlying append-only JSONL AuditLogger.
func (s *BoltStore) AuditLogger() *AuditLogger {
	return s.audit
}

// Close closes the bbolt database and owned audit logger.
func (s *BoltStore) Close() error {
	var firstErr error
	if s.db != nil {
		if err := s.db.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.ownsAudit && s.audit != nil {
		if err := s.audit.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// --- Persistence DTOs (preserve json:"-" security fields on disk inside bbolt) ---

type storedUser struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	Email        string     `json:"email"`
	DisplayName  string     `json:"display_name,omitempty"`
	PasswordHash string     `json:"password_hash,omitempty"`
	OIDCIssuer   string     `json:"oidc_issuer,omitempty"`
	OIDCSubject  string     `json:"oidc_subject,omitempty"`
	SystemRole   string     `json:"system_role"`
	DisabledAt   *time.Time `json:"disabled_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

func toStoredUser(u domain.User) storedUser {
	return storedUser{
		ID:           u.ID,
		Username:     u.Username,
		Email:        u.Email,
		DisplayName:  u.DisplayName,
		PasswordHash: u.PasswordHash,
		OIDCIssuer:   u.OIDCIssuer,
		OIDCSubject:  u.OIDCSubject,
		SystemRole:   u.SystemRole,
		DisabledAt:   copyTimePtr(u.DisabledAt),
		CreatedAt:    u.CreatedAt,
		UpdatedAt:    u.UpdatedAt,
	}
}

func (su storedUser) toDomain() domain.User {
	return domain.User{
		ID:           su.ID,
		Username:     su.Username,
		Email:        su.Email,
		DisplayName:  su.DisplayName,
		PasswordHash: su.PasswordHash,
		OIDCIssuer:   su.OIDCIssuer,
		OIDCSubject:  su.OIDCSubject,
		SystemRole:   su.SystemRole,
		DisabledAt:   copyTimePtr(su.DisabledAt),
		CreatedAt:    su.CreatedAt,
		UpdatedAt:    su.UpdatedAt,
	}
}

type storedWorkspace struct {
	ID         string    `json:"id"`
	Slug       string    `json:"slug"`
	Name       string    `json:"name"`
	WrappedDEK []byte    `json:"wrapped_dek"`
	KEKVersion int       `json:"kek_version"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (sw storedWorkspace) toDomain() domain.Workspace {
	return domain.Workspace{
		ID:         sw.ID,
		Slug:       sw.Slug,
		Name:       sw.Name,
		WrappedDEK: append([]byte(nil), sw.WrappedDEK...),
		KEKVersion: sw.KEKVersion,
		CreatedAt:  sw.CreatedAt,
		UpdatedAt:  sw.UpdatedAt,
	}
}

type storedToken struct {
	ID          string            `json:"id"`
	Prefix      string            `json:"prefix"`
	TokenHash   string            `json:"token_hash"`
	UserID      string            `json:"user_id"`
	WorkspaceID string            `json:"workspace_id"`
	Name        string            `json:"name,omitempty"`
	EnvRoles    map[string]string `json:"env_roles"`
	ExpiresAt   *time.Time        `json:"expires_at,omitempty"`
	RevokedAt   *time.Time        `json:"revoked_at,omitempty"`
	LastUsedAt  *time.Time        `json:"last_used_at,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
}

func (st storedToken) toDomain() domain.TokenRecord {
	return domain.TokenRecord{
		ID:          st.ID,
		Prefix:      st.Prefix,
		TokenHash:   st.TokenHash,
		UserID:      st.UserID,
		WorkspaceID: st.WorkspaceID,
		Name:        st.Name,
		EnvRoles:    copyStringMap(st.EnvRoles),
		ExpiresAt:   copyTimePtr(st.ExpiresAt),
		RevokedAt:   copyTimePtr(st.RevokedAt),
		LastUsedAt:  copyTimePtr(st.LastUsedAt),
		CreatedAt:   st.CreatedAt,
	}
}

type storedEnvVar struct {
	WorkspaceID string    `json:"workspace_id"`
	EnvName     string    `json:"env_name"`
	Scope       string    `json:"scope"`
	OwnerUserID string    `json:"owner_user_id,omitempty"`
	Key         string    `json:"key"`
	IsSecret    bool      `json:"is_secret"`
	AdminOnly   bool      `json:"admin_only,omitempty"`
	PlainValue  string    `json:"plain_value,omitempty"` // ALWAYS empty when IsSecret is true
	Ciphertext  []byte    `json:"ciphertext,omitempty"`
	Nonce       []byte    `json:"nonce,omitempty"`
	KeyVersion  int       `json:"key_version"`
	Version     int64     `json:"version"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (sv storedEnvVar) toDomain(includePlain bool) domain.EnvVarRecord {
	plain := ""
	if includePlain && !sv.IsSecret {
		plain = sv.PlainValue
	}
	return domain.EnvVarRecord{
		WorkspaceID: sv.WorkspaceID,
		EnvName:     sv.EnvName,
		Scope:       sv.Scope,
		OwnerUserID: sv.OwnerUserID,
		Key:         sv.Key,
		IsSecret:    sv.IsSecret,
		AdminOnly:   sv.AdminOnly,
		PlainValue:  plain,
		Ciphertext:  append([]byte(nil), sv.Ciphertext...),
		Nonce:       append([]byte(nil), sv.Nonce...),
		KeyVersion:  sv.KeyVersion,
		Version:     sv.Version,
		UpdatedBy:   sv.UpdatedBy,
		UpdatedAt:   sv.UpdatedAt,
	}
}

// --- Users & Workspaces ---

func (s *BoltStore) CreateUser(ctx context.Context, u domain.User) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	u.Username = strings.TrimSpace(u.Username)
	if u.Username == "" {
		return fmt.Errorf("%w: username is required", domain.ErrValidation)
	}
	if u.ID == "" {
		id, err := newRandomHexID(16)
		if err != nil {
			return err
		}
		u.ID = "usr_" + id
	}
	if u.SystemRole == "" {
		u.SystemRole = domain.RoleViewer
	}
	if !isValidRole(u.SystemRole) {
		return fmt.Errorf("%w: invalid system role %q", domain.ErrValidation, u.SystemRole)
	}
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = now
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		users := tx.Bucket(bucketUsers)
		byName := tx.Bucket(bucketUsersByUsername)
		byOIDC := tx.Bucket(bucketUsersByOIDC)

		if users.Get([]byte(u.ID)) != nil {
			return fmt.Errorf("%w: user id exists", domain.ErrConflict)
		}
		nameKey := []byte(strings.ToLower(u.Username))
		if byName.Get(nameKey) != nil {
			return fmt.Errorf("%w: username exists", domain.ErrConflict)
		}
		if u.OIDCIssuer != "" && u.OIDCSubject != "" {
			oidcKey := oidcCompositeKey(u.OIDCIssuer, u.OIDCSubject)
			if byOIDC.Get(oidcKey) != nil {
				return fmt.Errorf("%w: oidc identity exists", domain.ErrConflict)
			}
			if err := byOIDC.Put(oidcKey, []byte(u.ID)); err != nil {
				return err
			}
		}

		data, err := json.Marshal(toStoredUser(u))
		if err != nil {
			return err
		}
		if err := users.Put([]byte(u.ID), data); err != nil {
			return err
		}
		return byName.Put(nameKey, []byte(u.ID))
	})
}

func (s *BoltStore) GetUserByID(ctx context.Context, id string) (*domain.User, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if strings.TrimSpace(id) == "" {
		return nil, domain.ErrNotFound
	}
	var out *domain.User
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketUsers).Get([]byte(id))
		if raw == nil {
			return domain.ErrNotFound
		}
		var su storedUser
		if err := json.Unmarshal(raw, &su); err != nil {
			return err
		}
		u := su.toDomain()
		out = &u
		return nil
	})
	return out, err
}

func (s *BoltStore) GetUserByUsername(ctx context.Context, username string) (*domain.User, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	nameKey := []byte(strings.ToLower(strings.TrimSpace(username)))
	if len(nameKey) == 0 {
		return nil, domain.ErrNotFound
	}
	var out *domain.User
	err := s.db.View(func(tx *bolt.Tx) error {
		uid := tx.Bucket(bucketUsersByUsername).Get(nameKey)
		if uid == nil {
			return domain.ErrNotFound
		}
		raw := tx.Bucket(bucketUsers).Get(uid)
		if raw == nil {
			return domain.ErrNotFound
		}
		var su storedUser
		if err := json.Unmarshal(raw, &su); err != nil {
			return err
		}
		u := su.toDomain()
		out = &u
		return nil
	})
	return out, err
}

func (s *BoltStore) GetUserByOIDC(ctx context.Context, issuer, subject string) (*domain.User, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(subject) == "" {
		return nil, domain.ErrNotFound
	}
	var out *domain.User
	err := s.db.View(func(tx *bolt.Tx) error {
		uid := tx.Bucket(bucketUsersByOIDC).Get(oidcCompositeKey(issuer, subject))
		if uid == nil {
			return domain.ErrNotFound
		}
		raw := tx.Bucket(bucketUsers).Get(uid)
		if raw == nil {
			return domain.ErrNotFound
		}
		var su storedUser
		if err := json.Unmarshal(raw, &su); err != nil {
			return err
		}
		u := su.toDomain()
		out = &u
		return nil
	})
	return out, err
}

// ListUsers returns all persisted users with PasswordHash stripped, sorted deterministically by username.
func (s *BoltStore) ListUsers(ctx context.Context) ([]domain.User, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	var users []domain.User
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketUsers).ForEach(func(_, val []byte) error {
			if val == nil {
				return nil
			}
			var su storedUser
			if err := json.Unmarshal(val, &su); err != nil {
				return err
			}
			u := su.toDomain()
			u.PasswordHash = ""
			users = append(users, u)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(users, func(i, j int) bool {
		li, lj := strings.ToLower(users[i].Username), strings.ToLower(users[j].Username)
		if li != lj {
			return li < lj
		}
		return users[i].ID < users[j].ID
	})
	if users == nil {
		users = []domain.User{}
	}
	return users, nil
}

// SetUserDisabled sets or clears DisabledAt and updates UpdatedAt for userID.
func (s *BoltStore) SetUserDisabled(ctx context.Context, userID string, disabled bool) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return domain.ErrNotFound
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		users := tx.Bucket(bucketUsers)
		raw := users.Get([]byte(userID))
		if raw == nil {
			return domain.ErrNotFound
		}
		var su storedUser
		if err := json.Unmarshal(raw, &su); err != nil {
			return err
		}
		now := time.Now().UTC()
		if disabled {
			ts := now
			su.DisabledAt = &ts
		} else {
			su.DisabledAt = nil
		}
		su.UpdatedAt = now
		data, err := json.Marshal(su)
		if err != nil {
			return err
		}
		return users.Put([]byte(userID), data)
	})
}

func (s *BoltStore) CreateWorkspace(ctx context.Context, w domain.Workspace) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	w.Slug = strings.ToLower(strings.TrimSpace(w.Slug))
	w.Name = strings.TrimSpace(w.Name)
	if w.Slug == "" {
		return fmt.Errorf("%w: workspace slug is required", domain.ErrValidation)
	}
	if w.Name == "" {
		w.Name = w.Slug
	}
	if w.ID == "" {
		id, err := newRandomHexID(16)
		if err != nil {
			return err
		}
		w.ID = "ws_" + id
	}
	s.vaultMu.RLock()
	defer s.vaultMu.RUnlock()
	vlt := s.vault

	if w.KEKVersion < 1 {
		w.KEKVersion = vlt.KEKVersion()
	}
	if len(w.WrappedDEK) == 0 {
		var wrapped []byte
		if err := vlt.WithNewDEK(func(dek *[MasterKeySize]byte) error {
			var wErr error
			wrapped, wErr = vlt.WrapDEK(w.ID, dek[:], w.KEKVersion)
			return wErr
		}); err != nil {
			return err
		}
		w.WrappedDEK = wrapped
	} else {
		// Validate caller-provided wrapped DEK can actually be unwrapped with our master KEK.
		if err := vlt.WithDEK(w.ID, w.WrappedDEK, w.KEKVersion, func(*[MasterKeySize]byte) error { return nil }); err != nil {
			return err
		}
	}

	now := time.Now().UTC()
	if w.CreatedAt.IsZero() {
		w.CreatedAt = now
	}
	if w.UpdatedAt.IsZero() {
		w.UpdatedAt = now
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		wss := tx.Bucket(bucketWorkspaces)
		bySlug := tx.Bucket(bucketWorkspacesSlug)

		if wss.Get([]byte(w.ID)) != nil {
			return fmt.Errorf("%w: workspace id exists", domain.ErrConflict)
		}
		if bySlug.Get([]byte(w.Slug)) != nil {
			return fmt.Errorf("%w: workspace slug exists", domain.ErrConflict)
		}

		sw := storedWorkspace{
			ID:         w.ID,
			Slug:       w.Slug,
			Name:       w.Name,
			WrappedDEK: append([]byte(nil), w.WrappedDEK...),
			KEKVersion: w.KEKVersion,
			CreatedAt:  w.CreatedAt,
			UpdatedAt:  w.UpdatedAt,
		}
		data, err := json.Marshal(sw)
		if err != nil {
			return err
		}
		if err := wss.Put([]byte(w.ID), data); err != nil {
			return err
		}
		return bySlug.Put([]byte(w.Slug), []byte(w.ID))
	})
}

func (s *BoltStore) GetWorkspace(ctx context.Context, idOrSlug string) (*domain.Workspace, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	key := strings.TrimSpace(idOrSlug)
	if key == "" {
		return nil, domain.ErrNotFound
	}
	var out *domain.Workspace
	err := s.db.View(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, key)
		if err != nil {
			return err
		}
		ws := sw.toDomain()
		out = &ws
		return nil
	})
	return out, err
}

func getStoredWorkspaceTx(tx *bolt.Tx, idOrSlug string) (storedWorkspace, error) {
	wss := tx.Bucket(bucketWorkspaces)
	raw := wss.Get([]byte(idOrSlug))
	if raw == nil {
		if id := tx.Bucket(bucketWorkspacesSlug).Get([]byte(strings.ToLower(idOrSlug))); id != nil {
			raw = wss.Get(id)
		}
	}
	if raw == nil {
		return storedWorkspace{}, domain.ErrNotFound
	}
	var sw storedWorkspace
	if err := json.Unmarshal(raw, &sw); err != nil {
		return storedWorkspace{}, err
	}
	return sw, nil
}

// ListWorkspaces returns all persisted workspaces sorted deterministically by slug.
func (s *BoltStore) ListWorkspaces(ctx context.Context) ([]domain.Workspace, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	var out []domain.Workspace
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketWorkspaces).ForEach(func(_, val []byte) error {
			if val == nil {
				return nil
			}
			var sw storedWorkspace
			if err := json.Unmarshal(val, &sw); err != nil {
				return err
			}
			out = append(out, sw.toDomain())
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Slug != out[j].Slug {
			return out[i].Slug < out[j].Slug
		}
		return out[i].ID < out[j].ID
	})
	if out == nil {
		out = []domain.Workspace{}
	}
	return out, nil
}

// ListUserWorkspaces returns all workspaces where userID holds at least one EnvMembership.
func (s *BoltStore) ListUserWorkspaces(ctx context.Context, userID string) ([]domain.Workspace, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return []domain.Workspace{}, nil
	}
	var out []domain.Workspace
	err := s.db.View(func(tx *bolt.Tx) error {
		mBucket := tx.Bucket(bucketMemberships)
		if mBucket == nil {
			return nil
		}
		seen := make(map[string]struct{})
		return mBucket.ForEach(func(wsKey, v []byte) error {
			if v != nil {
				return nil
			}
			wsBucket := mBucket.Bucket(wsKey)
			if wsBucket == nil {
				return nil
			}
			userBucket := wsBucket.Bucket([]byte(userID))
			if userBucket == nil {
				return nil
			}
			if firstK, _ := userBucket.Cursor().First(); firstK == nil {
				return nil
			}
			sw, err := getStoredWorkspaceTx(tx, string(wsKey))
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					return nil
				}
				return err
			}
			if _, ok := seen[sw.ID]; ok {
				return nil
			}
			seen[sw.ID] = struct{}{}
			out = append(out, sw.toDomain())
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Slug != out[j].Slug {
			return out[i].Slug < out[j].Slug
		}
		return out[i].ID < out[j].ID
	})
	if out == nil {
		out = []domain.Workspace{}
	}
	return out, nil
}

// RotateKEK re-wraps every workspace DEK atomically under newMasterKey with an incremented KEKVersion.
// Pre-existing encrypted env secrets remain valid without touching individual secret rows.
func (s *BoltStore) RotateKEK(ctx context.Context, newMasterKey []byte) (int, error) {
	if err := ctxErr(ctx); err != nil {
		return 0, err
	}
	newVault, err := NewVault(newMasterKey)
	if err != nil {
		return 0, err
	}

	var rotated int
	err = func() error {
		s.vaultMu.Lock()
		defer s.vaultMu.Unlock()

		oldVault := s.vault
		if oldVault == nil {
			return ErrInvalidMasterKey
		}
		maxVer := oldVault.KEKVersion() + 1
		if maxVer < 2 {
			maxVer = 2
		}

		now := time.Now().UTC()
		txErr := s.db.Update(func(tx *bolt.Tx) error {
			wss := tx.Bucket(bucketWorkspaces)
			bySlug := tx.Bucket(bucketWorkspacesSlug)

			var existing []storedWorkspace
			if fErr := wss.ForEach(func(_, val []byte) error {
				if val == nil {
					return nil
				}
				var sw storedWorkspace
				if uErr := json.Unmarshal(val, &sw); uErr != nil {
					return uErr
				}
				existing = append(existing, sw)
				return nil
			}); fErr != nil {
				return fErr
			}

			for _, sw := range existing {
				curVer := sw.KEKVersion
				if curVer < 1 {
					curVer = oldVault.KEKVersion()
				}
				nextVer := curVer + 1
				if nextVer < 2 {
					nextVer = 2
				}
				var rewrapped []byte
				if uErr := oldVault.WithDEK(sw.ID, sw.WrappedDEK, curVer, func(dek *[MasterKeySize]byte) error {
					var wErr error
					rewrapped, wErr = newVault.WrapDEKWithVersion(sw.ID, dek[:], nextVer)
					if wErr != nil {
						return fmt.Errorf("rewrap dek for workspace %s: %w", sw.ID, wErr)
					}
					return nil
				}); uErr != nil {
					if strings.HasPrefix(uErr.Error(), "rewrap dek") {
						return uErr
					}
					return fmt.Errorf("unwrap dek for workspace %s: %w", sw.ID, uErr)
				}

				sw.WrappedDEK = rewrapped
				sw.KEKVersion = nextVer
				sw.UpdatedAt = now

				data, mErr := json.Marshal(sw)
				if mErr != nil {
					return mErr
				}
				if pErr := wss.Put([]byte(sw.ID), data); pErr != nil {
					return pErr
				}
				if pErr := bySlug.Put([]byte(sw.Slug), []byte(sw.ID)); pErr != nil {
					return pErr
				}
				if nextVer > maxVer {
					maxVer = nextVer
				}
				rotated++
			}
			return nil
		})
		if txErr != nil {
			return txErr
		}

		newVault.kekVersion = maxVer
		s.vault = newVault
		return nil
	}()
	if err != nil {
		return 0, err
	}

	if s.audit != nil {
		_ = s.audit.Append(ctx, domain.AuditEvent{
			Action:     "vault.rotate_kek",
			TargetType: "vault",
			Outcome:    "success",
			Summary: map[string]string{
				"workspaces_rotated": strconv.Itoa(rotated),
			},
		})
	}
	return rotated, nil
}

// --- Per-Environment RBAC & PATs ---

func (s *BoltStore) SetEnvMembership(ctx context.Context, m domain.EnvMembership) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	m.WorkspaceID = strings.TrimSpace(m.WorkspaceID)
	m.UserID = strings.TrimSpace(m.UserID)
	m.EnvName = strings.TrimSpace(m.EnvName)
	if m.WorkspaceID == "" || m.UserID == "" || m.EnvName == "" {
		return fmt.Errorf("%w: workspace_id, user_id, and env_name are required", domain.ErrValidation)
	}
	if !isValidRole(m.Role) {
		return fmt.Errorf("%w: invalid role %q", domain.ErrValidation, m.Role)
	}
	now := time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	if m.UpdatedAt.IsZero() {
		m.UpdatedAt = now
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		wsBucket, err := tx.Bucket(bucketMemberships).CreateBucketIfNotExists([]byte(m.WorkspaceID))
		if err != nil {
			return err
		}
		userBucket, err := wsBucket.CreateBucketIfNotExists([]byte(m.UserID))
		if err != nil {
			return err
		}
		// Preserve original CreatedAt on update if already present.
		if prevRaw := userBucket.Get([]byte(m.EnvName)); prevRaw != nil {
			var prev domain.EnvMembership
			if err := json.Unmarshal(prevRaw, &prev); err == nil && !prev.CreatedAt.IsZero() {
				m.CreatedAt = prev.CreatedAt
			}
		}
		data, err := json.Marshal(m)
		if err != nil {
			return err
		}
		return userBucket.Put([]byte(m.EnvName), data)
	})
}

func (s *BoltStore) GetEnvRole(ctx context.Context, workspaceID, userID, envName string) (string, error) {
	if err := ctxErr(ctx); err != nil {
		return "", err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	userID = strings.TrimSpace(userID)
	envName = strings.TrimSpace(envName)
	if workspaceID == "" || userID == "" || envName == "" {
		return "", domain.ErrNotFound
	}

	var role string
	err := s.db.View(func(tx *bolt.Tx) error {
		wsBucket := tx.Bucket(bucketMemberships).Bucket([]byte(workspaceID))
		if wsBucket == nil {
			return domain.ErrNotFound
		}
		userBucket := wsBucket.Bucket([]byte(userID))
		if userBucket == nil {
			return domain.ErrNotFound
		}

		// Exact env match always wins over "*" wildcard fallback.
		raw := userBucket.Get([]byte(envName))
		if raw == nil && envName != "*" {
			raw = userBucket.Get([]byte("*"))
		}
		if raw == nil {
			return domain.ErrNotFound
		}
		var m domain.EnvMembership
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		role = m.Role
		return nil
	})
	return role, err
}

// ListEnvMemberships returns all RBAC memberships for workspaceID (ID or slug), sorted deterministically.
func (s *BoltStore) ListEnvMemberships(ctx context.Context, workspaceID string) ([]domain.EnvMembership, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("%w: workspace_id is required", domain.ErrValidation)
	}
	var out []domain.EnvMembership
	err := s.db.View(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		mRoot := tx.Bucket(bucketMemberships)
		if mRoot == nil {
			return nil
		}
		wsBucket := mRoot.Bucket([]byte(sw.ID))
		if wsBucket == nil && sw.ID != workspaceID {
			wsBucket = mRoot.Bucket([]byte(workspaceID))
		}
		if wsBucket == nil {
			return nil
		}
		return wsBucket.ForEach(func(userKey, v []byte) error {
			if v != nil {
				return nil
			}
			userBucket := wsBucket.Bucket(userKey)
			if userBucket == nil {
				return nil
			}
			return userBucket.ForEach(func(_, envVal []byte) error {
				if envVal == nil {
					return nil
				}
				var m domain.EnvMembership
				if err := json.Unmarshal(envVal, &m); err != nil {
					return err
				}
				out = append(out, m)
				return nil
			})
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UserID != out[j].UserID {
			return out[i].UserID < out[j].UserID
		}
		return out[i].EnvName < out[j].EnvName
	})
	if out == nil {
		out = []domain.EnvMembership{}
	}
	return out, nil
}

// DeleteEnvMembership removes a user's RBAC membership for (workspaceID, envName).
func (s *BoltStore) DeleteEnvMembership(ctx context.Context, workspaceID, userID, envName string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	userID = strings.TrimSpace(userID)
	envName = strings.TrimSpace(envName)
	if workspaceID == "" || userID == "" || envName == "" {
		return fmt.Errorf("%w: workspace_id, user_id, and env_name are required", domain.ErrValidation)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		mRoot := tx.Bucket(bucketMemberships)
		wsBucket := mRoot.Bucket([]byte(workspaceID))
		if wsBucket == nil {
			if sw, err := getStoredWorkspaceTx(tx, workspaceID); err == nil {
				wsBucket = mRoot.Bucket([]byte(sw.ID))
			}
		}
		if wsBucket == nil {
			return domain.ErrNotFound
		}
		userBucket := wsBucket.Bucket([]byte(userID))
		if userBucket == nil {
			return domain.ErrNotFound
		}
		if userBucket.Get([]byte(envName)) == nil {
			return domain.ErrNotFound
		}
		return userBucket.Delete([]byte(envName))
	})
}

func (s *BoltStore) CreateToken(ctx context.Context, t domain.TokenRecord) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if strings.TrimSpace(t.TokenHash) == "" || strings.TrimSpace(t.UserID) == "" || strings.TrimSpace(t.WorkspaceID) == "" {
		return fmt.Errorf("%w: token_hash, user_id, and workspace_id are required", domain.ErrValidation)
	}
	if len(t.EnvRoles) == 0 {
		return fmt.Errorf("%w: env_roles must not be empty", domain.ErrValidation)
	}
	for env, role := range t.EnvRoles {
		if strings.TrimSpace(env) == "" || !isValidRole(role) {
			return fmt.Errorf("%w: invalid env_role %q: %q", domain.ErrValidation, env, role)
		}
	}
	if t.ID == "" {
		id, err := newRandomHexID(16)
		if err != nil {
			return err
		}
		t.ID = "tok_" + id
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		toks := tx.Bucket(bucketTokens)
		byHash := tx.Bucket(bucketTokensByHash)

		if toks.Get([]byte(t.ID)) != nil {
			return fmt.Errorf("%w: token id exists", domain.ErrConflict)
		}
		if byHash.Get([]byte(t.TokenHash)) != nil {
			return fmt.Errorf("%w: token hash exists", domain.ErrConflict)
		}

		st := storedToken{
			ID:          t.ID,
			Prefix:      t.Prefix,
			TokenHash:   t.TokenHash,
			UserID:      t.UserID,
			WorkspaceID: t.WorkspaceID,
			Name:        t.Name,
			EnvRoles:    copyStringMap(t.EnvRoles),
			ExpiresAt:   copyTimePtr(t.ExpiresAt),
			RevokedAt:   copyTimePtr(t.RevokedAt),
			LastUsedAt:  copyTimePtr(t.LastUsedAt),
			CreatedAt:   t.CreatedAt,
		}
		data, err := json.Marshal(st)
		if err != nil {
			return err
		}
		if err := toks.Put([]byte(t.ID), data); err != nil {
			return err
		}
		return byHash.Put([]byte(t.TokenHash), []byte(t.ID))
	})
}

func (s *BoltStore) GetTokenByHash(ctx context.Context, tokenHash string) (*domain.TokenRecord, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if strings.TrimSpace(tokenHash) == "" {
		return nil, domain.ErrNotFound
	}
	var out *domain.TokenRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		id := tx.Bucket(bucketTokensByHash).Get([]byte(tokenHash))
		if id == nil {
			return domain.ErrNotFound
		}
		raw := tx.Bucket(bucketTokens).Get(id)
		if raw == nil {
			return domain.ErrNotFound
		}
		var st storedToken
		if err := json.Unmarshal(raw, &st); err != nil {
			return err
		}
		rec := st.toDomain()
		out = &rec
		return nil
	})
	return out, err
}

// GetTokenByID fetches a persisted token record by its token ID.
func (s *BoltStore) GetTokenByID(ctx context.Context, tokenID string) (*domain.TokenRecord, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if strings.TrimSpace(tokenID) == "" {
		return nil, domain.ErrNotFound
	}
	var out *domain.TokenRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketTokens).Get([]byte(tokenID))
		if raw == nil {
			return domain.ErrNotFound
		}
		var st storedToken
		if err := json.Unmarshal(raw, &st); err != nil {
			return err
		}
		rec := st.toDomain()
		out = &rec
		return nil
	})
	return out, err
}

func (s *BoltStore) RevokeToken(ctx context.Context, tokenID string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if strings.TrimSpace(tokenID) == "" {
		return domain.ErrNotFound
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		toks := tx.Bucket(bucketTokens)
		raw := toks.Get([]byte(tokenID))
		if raw == nil {
			return domain.ErrNotFound
		}
		var st storedToken
		if err := json.Unmarshal(raw, &st); err != nil {
			return err
		}
		if st.RevokedAt == nil {
			now := time.Now().UTC()
			st.RevokedAt = &now
			data, err := json.Marshal(st)
			if err != nil {
				return err
			}
			return toks.Put([]byte(tokenID), data)
		}
		return nil
	})
}

// TouchToken updates LastUsedAt for an existing PAT.
func (s *BoltStore) TouchToken(ctx context.Context, tokenID string, usedAt time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		toks := tx.Bucket(bucketTokens)
		raw := toks.Get([]byte(tokenID))
		if raw == nil {
			return domain.ErrNotFound
		}
		var st storedToken
		if err := json.Unmarshal(raw, &st); err != nil {
			return err
		}
		ts := usedAt.UTC()
		st.LastUsedAt = &ts
		data, err := json.Marshal(st)
		if err != nil {
			return err
		}
		return toks.Put([]byte(tokenID), data)
	})
}

// --- Encrypted Secrets & Environment Variables ---

func (s *BoltStore) PutEnvVar(ctx context.Context, v domain.EnvVarRecord) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if err := validateEnvVarKeyAndScope(v.WorkspaceID, v.EnvName, v.Scope, v.OwnerUserID, v.Key); err != nil {
		return err
	}

	s.vaultMu.RLock()
	defer s.vaultMu.RUnlock()
	vlt := s.vault

	return s.db.Update(func(tx *bolt.Tx) error {
		return s.putEnvVarTx(tx, vlt, v)
	})
}

// PutEnvVars atomically persists a batch of EnvVarRecord values in a single bbolt transaction.
// If any item fails validation, encryption, or optimistic version checks (ErrConflict),
// the entire transaction is rolled back with zero partial writes.
func (s *BoltStore) PutEnvVars(ctx context.Context, vars []domain.EnvVarRecord) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if len(vars) == 0 {
		return nil
	}
	for _, v := range vars {
		if err := validateEnvVarKeyAndScope(v.WorkspaceID, v.EnvName, v.Scope, v.OwnerUserID, v.Key); err != nil {
			return err
		}
	}

	s.vaultMu.RLock()
	defer s.vaultMu.RUnlock()
	vlt := s.vault

	return s.db.Update(func(tx *bolt.Tx) error {
		for _, v := range vars {
			if err := s.putEnvVarTx(tx, vlt, v); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *BoltStore) putEnvVarTx(tx *bolt.Tx, vlt *Vault, v domain.EnvVarRecord) error {
	sw, err := getStoredWorkspaceTx(tx, v.WorkspaceID)
	if err != nil {
		return err
	}
	ws := sw.toDomain()

	keyBucket, err := ensureEnvVarBucketTx(tx, v.WorkspaceID, v.EnvName, v.Scope, v.OwnerUserID)
	if err != nil {
		return err
	}

	var nextVersion int64 = 1
	if prevRaw := keyBucket.Get([]byte(v.Key)); prevRaw != nil {
		var prev storedEnvVar
		if err := json.Unmarshal(prevRaw, &prev); err != nil {
			return err
		}
		if v.Version > 0 && prev.Version != v.Version {
			return fmt.Errorf("%w: expected version %d, current %d", domain.ErrConflict, v.Version, prev.Version)
		}
		nextVersion = prev.Version + 1
	} else if v.Version > 0 {
		return fmt.Errorf("%w: expected existing version %d", domain.ErrConflict, v.Version)
	}

	now := v.UpdatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	sv := storedEnvVar{
		WorkspaceID: v.WorkspaceID,
		EnvName:     v.EnvName,
		Scope:       v.Scope,
		OwnerUserID: v.OwnerUserID,
		Key:         v.Key,
		IsSecret:    v.IsSecret,
		AdminOnly:   v.AdminOnly,
		KeyVersion:  ws.KEKVersion,
		Version:     nextVersion,
		UpdatedBy:   v.UpdatedBy,
		UpdatedAt:   now,
	}

	if v.IsSecret {
		if len(v.Ciphertext) > 0 {
			if len(v.Nonce) == 0 {
				return fmt.Errorf("%w: nonce is required with pre-encrypted ciphertext", domain.ErrValidation)
			}
			sv.Ciphertext = append([]byte(nil), v.Ciphertext...)
			sv.Nonce = append([]byte(nil), v.Nonce...)
			if v.KeyVersion > 0 {
				sv.KeyVersion = v.KeyVersion
			}
		} else {
			enc, err := vlt.EncryptEnvVar(ws, v)
			if err != nil {
				return err
			}
			sv.Ciphertext = enc.Ciphertext
			sv.Nonce = enc.Nonce
			sv.KeyVersion = enc.KeyVersion
		}
		// Never persist plaintext for secret records.
		sv.PlainValue = ""
	} else {
		sv.PlainValue = v.PlainValue
	}

	data, err := json.Marshal(sv)
	if err != nil {
		return err
	}
	return keyBucket.Put([]byte(v.Key), data)
}

func (s *BoltStore) GetEnvVar(ctx context.Context, workspaceID, envName, scope, ownerUserID, key string) (*domain.EnvVarRecord, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if err := validateEnvVarKeyAndScope(workspaceID, envName, scope, ownerUserID, key); err != nil {
		return nil, err
	}

	s.vaultMu.RLock()
	defer s.vaultMu.RUnlock()
	vlt := s.vault

	var ws domain.Workspace
	var rec domain.EnvVarRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		ws = sw.toDomain()

		keyBucket := findEnvVarBucketTx(tx, workspaceID, envName, scope, ownerUserID)
		if keyBucket == nil {
			return domain.ErrNotFound
		}
		raw := keyBucket.Get([]byte(key))
		if raw == nil {
			return domain.ErrNotFound
		}
		var sv storedEnvVar
		if err := json.Unmarshal(raw, &sv); err != nil {
			return err
		}
		rec = sv.toDomain(true)
		return nil
	})
	if err != nil {
		return nil, err
	}

	if rec.IsSecret {
		// Force slot identity to match requested coordinates so any blob relocation fails AAD check.
		rec.WorkspaceID = workspaceID
		rec.EnvName = envName
		rec.Scope = scope
		rec.OwnerUserID = ownerUserID
		rec.Key = key
		dec, err := vlt.DecryptEnvVar(ws, rec)
		if err != nil {
			return nil, err
		}
		return &dec, nil
	}
	return &rec, nil
}

func (s *BoltStore) ListEnvVars(ctx context.Context, workspaceID, envName string) ([]domain.EnvVarRecord, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	envName = strings.TrimSpace(envName)
	if workspaceID == "" || envName == "" {
		return nil, fmt.Errorf("%w: workspace_id and env_name are required", domain.ErrValidation)
	}

	var vars []domain.EnvVarRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		if _, err := getStoredWorkspaceTx(tx, workspaceID); err != nil {
			return err
		}
		wsBucket := tx.Bucket(bucketEnvVars).Bucket([]byte(workspaceID))
		if wsBucket == nil {
			return nil
		}
		envBucket := wsBucket.Bucket([]byte(envName))
		if envBucket == nil {
			return nil
		}

		if shared := envBucket.Bucket([]byte(domain.ScopeShared)); shared != nil {
			err := shared.ForEach(func(_, val []byte) error {
				if val == nil {
					return nil
				}
				var sv storedEnvVar
				if err := json.Unmarshal(val, &sv); err != nil {
					return err
				}
				// PlainValue stays empty for secret records; non-secret values are returned.
				vars = append(vars, sv.toDomain(true))
				return nil
			})
			if err != nil {
				return err
			}
		}

		if overrides := envBucket.Bucket([]byte(domain.ScopeUserOverride)); overrides != nil {
			err := overrides.ForEach(func(ownerKey, val []byte) error {
				if val != nil {
					return nil
				}
				ownerBucket := overrides.Bucket(ownerKey)
				if ownerBucket == nil {
					return nil
				}
				return ownerBucket.ForEach(func(_, itemVal []byte) error {
					if itemVal == nil {
						return nil
					}
					var sv storedEnvVar
					if err := json.Unmarshal(itemVal, &sv); err != nil {
						return err
					}
					vars = append(vars, sv.toDomain(true))
					return nil
				})
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(vars, func(i, j int) bool {
		if vars[i].Scope != vars[j].Scope {
			return vars[i].Scope < vars[j].Scope
		}
		if vars[i].OwnerUserID != vars[j].OwnerUserID {
			return vars[i].OwnerUserID < vars[j].OwnerUserID
		}
		return vars[i].Key < vars[j].Key
	})
	if vars == nil {
		vars = []domain.EnvVarRecord{}
	}
	return vars, nil
}

func (s *BoltStore) DeleteEnvVar(ctx context.Context, workspaceID, envName, scope, ownerUserID, key string, expectedVersion int64) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if err := validateEnvVarKeyAndScope(workspaceID, envName, scope, ownerUserID, key); err != nil {
		return err
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		keyBucket := findEnvVarBucketTx(tx, workspaceID, envName, scope, ownerUserID)
		if keyBucket == nil {
			return domain.ErrNotFound
		}
		raw := keyBucket.Get([]byte(key))
		if raw == nil {
			return domain.ErrNotFound
		}
		if expectedVersion > 0 {
			var sv storedEnvVar
			if err := json.Unmarshal(raw, &sv); err != nil {
				return err
			}
			if sv.Version != expectedVersion {
				return fmt.Errorf("%w: expected version %d, current %d", domain.ErrConflict, expectedVersion, sv.Version)
			}
		}
		return keyBucket.Delete([]byte(key))
	})
}

func validateEnvVarKeyAndScope(workspaceID, envName, scope, ownerUserID, key string) error {
	if strings.TrimSpace(workspaceID) == "" || strings.TrimSpace(envName) == "" || strings.TrimSpace(key) == "" {
		return fmt.Errorf("%w: workspace_id, env_name, and key are required", domain.ErrValidation)
	}
	switch scope {
	case domain.ScopeShared:
		if strings.TrimSpace(ownerUserID) != "" {
			return fmt.Errorf("%w: owner_user_id must be empty for shared scope", domain.ErrValidation)
		}
	case domain.ScopeUserOverride:
		if strings.TrimSpace(ownerUserID) == "" {
			return fmt.Errorf("%w: owner_user_id is required for user_override scope", domain.ErrValidation)
		}
	default:
		return fmt.Errorf("%w: invalid scope %q", domain.ErrValidation, scope)
	}
	return nil
}

func ensureEnvVarBucketTx(tx *bolt.Tx, workspaceID, envName, scope, ownerUserID string) (*bolt.Bucket, error) {
	wsBucket, err := tx.Bucket(bucketEnvVars).CreateBucketIfNotExists([]byte(workspaceID))
	if err != nil {
		return nil, err
	}
	envBucket, err := wsBucket.CreateBucketIfNotExists([]byte(envName))
	if err != nil {
		return nil, err
	}
	scopeBucket, err := envBucket.CreateBucketIfNotExists([]byte(scope))
	if err != nil {
		return nil, err
	}
	if scope == domain.ScopeUserOverride {
		return scopeBucket.CreateBucketIfNotExists([]byte(ownerUserID))
	}
	return scopeBucket, nil
}

func findEnvVarBucketTx(tx *bolt.Tx, workspaceID, envName, scope, ownerUserID string) *bolt.Bucket {
	wsBucket := tx.Bucket(bucketEnvVars).Bucket([]byte(workspaceID))
	if wsBucket == nil {
		return nil
	}
	envBucket := wsBucket.Bucket([]byte(envName))
	if envBucket == nil {
		return nil
	}
	scopeBucket := envBucket.Bucket([]byte(scope))
	if scopeBucket == nil {
		return nil
	}
	if scope == domain.ScopeUserOverride {
		return scopeBucket.Bucket([]byte(ownerUserID))
	}
	return scopeBucket
}

// --- Safe Metadata Views & Persistence Helpers ---

// PutCollectionRequest stores a secret-free saved collection RequestData in the workspace
// with normalized collection/request IDs, optimistic Version checks, and timestamps.
func (s *BoltStore) PutCollectionRequest(ctx context.Context, workspaceID, collectionID, requestID string, req domain.RequestData) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	collectionID = strings.ToLower(strings.TrimSpace(collectionID))
	requestID = strings.ToLower(strings.TrimSpace(requestID))
	if workspaceID == "" || collectionID == "" || requestID == "" || strings.Contains(collectionID, "//") || strings.Contains(requestID, "//") {
		return fmt.Errorf("%w: workspace_id, collection_id, and request_id are required", domain.ErrValidation)
	}
	stored := cloneRequestData(req)

	return s.db.Update(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		wsBucket, err := tx.Bucket(bucketCollections).CreateBucketIfNotExists([]byte(sw.ID))
		if err != nil {
			return err
		}
		colBucket, err := wsBucket.CreateBucketIfNotExists([]byte(collectionID))
		if err != nil {
			return err
		}

		nowStr := time.Now().UTC().Format(time.RFC3339)
		var nextVersion int64 = 1
		if prevRaw := colBucket.Get([]byte(requestID)); prevRaw != nil {
			var prev domain.RequestData
			if err := json.Unmarshal(prevRaw, &prev); err != nil {
				return err
			}
			if stored.Version > 0 && prev.Version != stored.Version {
				return fmt.Errorf("%w: expected version %d, current %d", domain.ErrConflict, stored.Version, prev.Version)
			}
			nextVersion = prev.Version + 1
			if strings.TrimSpace(prev.CreatedAt) != "" {
				stored.CreatedAt = prev.CreatedAt
			}
		} else if stored.Version > 0 {
			return fmt.Errorf("%w: expected existing version %d", domain.ErrConflict, stored.Version)
		}

		if strings.TrimSpace(stored.CreatedAt) == "" {
			stored.CreatedAt = nowStr
		}
		stored.Version = nextVersion
		stored.UpdatedAt = nowStr

		data, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		return colBucket.Put([]byte(requestID), data)
	})
}

// GetCollectionRequest retrieves a saved RequestData for execution or inspection.
func (s *BoltStore) GetCollectionRequest(ctx context.Context, workspaceID, collectionID, requestID string) (*domain.RequestData, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	collectionID = strings.ToLower(strings.TrimSpace(collectionID))
	requestID = strings.ToLower(strings.TrimSpace(requestID))
	if workspaceID == "" || collectionID == "" || requestID == "" {
		return nil, domain.ErrNotFound
	}
	var out *domain.RequestData
	err := s.db.View(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		wsBucket := findWorkspaceSubBucketTx(tx, bucketCollections, sw.ID, workspaceID)
		if wsBucket == nil {
			return domain.ErrNotFound
		}
		colBucket := wsBucket.Bucket([]byte(collectionID))
		if colBucket == nil {
			return domain.ErrNotFound
		}
		raw := colBucket.Get([]byte(requestID))
		if raw == nil {
			return domain.ErrNotFound
		}
		var req domain.RequestData
		if err := json.Unmarshal(raw, &req); err != nil {
			return err
		}
		cp := cloneRequestData(req)
		out = &cp
		return nil
	})
	return out, err
}

// DeleteCollectionRequest removes a saved RequestData entry, returning domain.ErrNotFound if absent.
func (s *BoltStore) DeleteCollectionRequest(ctx context.Context, workspaceID, collectionID, requestID string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	collectionID = strings.ToLower(strings.TrimSpace(collectionID))
	requestID = strings.ToLower(strings.TrimSpace(requestID))
	if workspaceID == "" || collectionID == "" || requestID == "" {
		return fmt.Errorf("%w: workspace_id, collection_id, and request_id are required", domain.ErrValidation)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		wsBucket := findWorkspaceSubBucketTx(tx, bucketCollections, sw.ID, workspaceID)
		if wsBucket == nil {
			return domain.ErrNotFound
		}
		colBucket := wsBucket.Bucket([]byte(collectionID))
		if colBucket == nil {
			return domain.ErrNotFound
		}
		if colBucket.Get([]byte(requestID)) == nil {
			return domain.ErrNotFound
		}
		if err := colBucket.Delete([]byte(requestID)); err != nil {
			return err
		}
		if k, _ := colBucket.Cursor().First(); k == nil {
			_ = wsBucket.DeleteBucket([]byte(collectionID))
		}
		return nil
	})
}

// PutConnection stores a ConnectionProfile in the workspace under canonical lowercase lookup with optimistic Version checks.
func (s *BoltStore) PutConnection(ctx context.Context, workspaceID string, conn domain.ConnectionProfile) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	conn.Name = strings.TrimSpace(conn.Name)
	if workspaceID == "" || conn.Name == "" {
		return fmt.Errorf("%w: workspace_id and connection name are required", domain.ErrValidation)
	}
	canonKey := strings.ToLower(conn.Name)
	stored := cloneConnectionProfile(conn)

	return s.db.Update(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		wsBucket, err := tx.Bucket(bucketConnections).CreateBucketIfNotExists([]byte(sw.ID))
		if err != nil {
			return err
		}

		matchedKey, prevRaw := findConnectionEntryTx(wsBucket, conn.Name)
		var nextVersion int64 = 1
		if prevRaw != nil {
			var prev domain.ConnectionProfile
			if err := json.Unmarshal(prevRaw, &prev); err != nil {
				return err
			}
			if stored.Version > 0 && prev.Version != stored.Version {
				return fmt.Errorf("%w: expected version %d, current %d", domain.ErrConflict, stored.Version, prev.Version)
			}
			nextVersion = prev.Version + 1
			if string(matchedKey) != canonKey {
				_ = wsBucket.Delete(matchedKey)
			}
		} else if stored.Version > 0 {
			return fmt.Errorf("%w: expected existing version %d", domain.ErrConflict, stored.Version)
		}

		stored.Version = nextVersion
		data, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		return wsBucket.Put([]byte(canonKey), data)
	})
}

// GetConnection retrieves a stored ConnectionProfile (case-insensitive by name).
func (s *BoltStore) GetConnection(ctx context.Context, workspaceID, name string) (*domain.ConnectionProfile, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	name = strings.TrimSpace(name)
	if workspaceID == "" || name == "" {
		return nil, domain.ErrNotFound
	}
	var out *domain.ConnectionProfile
	err := s.db.View(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		wsBucket := findWorkspaceSubBucketTx(tx, bucketConnections, sw.ID, workspaceID)
		if wsBucket == nil {
			return domain.ErrNotFound
		}
		_, raw := findConnectionEntryTx(wsBucket, name)
		if raw == nil {
			return domain.ErrNotFound
		}
		var conn domain.ConnectionProfile
		if err := json.Unmarshal(raw, &conn); err != nil {
			return err
		}
		cp := cloneConnectionProfile(conn)
		out = &cp
		return nil
	})
	return out, err
}

// DeleteConnection removes a ConnectionProfile (case-insensitive by name), returning domain.ErrNotFound if absent.
func (s *BoltStore) DeleteConnection(ctx context.Context, workspaceID, name string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	workspaceID = strings.TrimSpace(workspaceID)
	name = strings.TrimSpace(name)
	if workspaceID == "" || name == "" {
		return fmt.Errorf("%w: workspace_id and connection name are required", domain.ErrValidation)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		wsBucket := findWorkspaceSubBucketTx(tx, bucketConnections, sw.ID, workspaceID)
		if wsBucket == nil {
			return domain.ErrNotFound
		}
		matchedKey, raw := findConnectionEntryTx(wsBucket, name)
		if raw == nil {
			return domain.ErrNotFound
		}
		return wsBucket.Delete(matchedKey)
	})
}

func (s *BoltStore) ListCollections(ctx context.Context, workspaceID string) ([]domain.CollectionSummary, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	var cols []domain.CollectionSummary
	err := s.db.View(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		wsBucket := findWorkspaceSubBucketTx(tx, bucketCollections, sw.ID, workspaceID)
		if wsBucket == nil {
			return nil
		}
		return wsBucket.ForEach(func(colKey, v []byte) error {
			if v != nil {
				return nil
			}
			colID := string(colKey)
			colBucket := wsBucket.Bucket(colKey)
			if colBucket == nil {
				return nil
			}
			envSet := make(map[string]struct{})
			var reqs []domain.RequestSummary
			err := colBucket.ForEach(func(reqKey, reqVal []byte) error {
				if reqVal == nil {
					return nil
				}
				var rd domain.RequestData
				if err := json.Unmarshal(reqVal, &rd); err != nil {
					return err
				}
				rs := buildRequestSummary(colID, string(reqKey), rd)
				for _, env := range rs.RequiredEnvs {
					envSet[env] = struct{}{}
				}
				reqs = append(reqs, rs)
				return nil
			})
			if err != nil {
				return err
			}
			sortRequestSummaries(reqs)
			cols = append(cols, domain.CollectionSummary{
				ID:           colID,
				Name:         colID,
				RequiredEnvs: sortedKeys(envSet),
				Requests:     reqs,
			})
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(cols, func(i, j int) bool { return cols[i].ID < cols[j].ID })
	if cols == nil {
		cols = []domain.CollectionSummary{}
	}
	return cols, nil
}

func (s *BoltStore) GetRequestSummary(ctx context.Context, workspaceID, collectionID, requestID string) (*domain.RequestSummary, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	collectionID = strings.ToLower(strings.TrimSpace(collectionID))
	requestID = strings.ToLower(strings.TrimSpace(requestID))
	var out *domain.RequestSummary
	err := s.db.View(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		wsBucket := findWorkspaceSubBucketTx(tx, bucketCollections, sw.ID, workspaceID)
		if wsBucket == nil {
			return domain.ErrNotFound
		}
		colBucket := wsBucket.Bucket([]byte(collectionID))
		if colBucket == nil {
			return domain.ErrNotFound
		}
		raw := colBucket.Get([]byte(requestID))
		if raw == nil {
			return domain.ErrNotFound
		}
		var rd domain.RequestData
		if err := json.Unmarshal(raw, &rd); err != nil {
			return err
		}
		rs := buildRequestSummary(collectionID, requestID, rd)
		out = &rs
		return nil
	})
	return out, err
}

func (s *BoltStore) ListConnections(ctx context.Context, workspaceID string) ([]domain.ConnectionSummary, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	var list []domain.ConnectionSummary
	err := s.db.View(func(tx *bolt.Tx) error {
		sw, err := getStoredWorkspaceTx(tx, workspaceID)
		if err != nil {
			return err
		}
		wsBucket := findWorkspaceSubBucketTx(tx, bucketConnections, sw.ID, workspaceID)
		if wsBucket == nil {
			return nil
		}
		return wsBucket.ForEach(func(_, val []byte) error {
			if val == nil {
				return nil
			}
			var cp domain.ConnectionProfile
			if err := json.Unmarshal(val, &cp); err != nil {
				return err
			}
			list = append(list, buildConnectionSummary(cp))
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	if list == nil {
		list = []domain.ConnectionSummary{}
	}
	return list, nil
}

// --- Audit Trail ---

func (s *BoltStore) AppendAudit(ctx context.Context, ev domain.AuditEvent) error {
	if s.audit == nil {
		return errors.New("audit logger not configured")
	}
	return s.audit.Append(ctx, ev)
}

func (s *BoltStore) ListAudit(ctx context.Context, workspaceID string, limit int) ([]domain.AuditEvent, error) {
	if s.audit == nil {
		return nil, errors.New("audit logger not configured")
	}
	return s.audit.List(ctx, workspaceID, limit)
}

// --- Helpers ---

func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

func isValidRole(role string) bool {
	switch role {
	case domain.RoleOwner, domain.RoleAdmin, domain.RoleEditor, domain.RoleRunner, domain.RoleViewer:
		return true
	default:
		return false
	}
}

func oidcCompositeKey(issuer, subject string) []byte {
	return []byte(strings.TrimRight(strings.TrimSpace(issuer), "/") + "\x00" + strings.TrimSpace(subject))
}

func copyTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func copyStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	cp := make(map[string]string, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

func findWorkspaceSubBucketTx(tx *bolt.Tx, rootBucket []byte, resolvedID, rawIDOrSlug string) *bolt.Bucket {
	root := tx.Bucket(rootBucket)
	if root == nil {
		return nil
	}
	if b := root.Bucket([]byte(resolvedID)); b != nil {
		return b
	}
	if rawIDOrSlug != "" && rawIDOrSlug != resolvedID {
		return root.Bucket([]byte(rawIDOrSlug))
	}
	return nil
}

func findConnectionEntryTx(wsBucket *bolt.Bucket, name string) (key, val []byte) {
	canon := strings.ToLower(strings.TrimSpace(name))
	if canon == "" {
		return nil, nil
	}
	if raw := wsBucket.Get([]byte(canon)); raw != nil {
		return []byte(canon), raw
	}
	if raw := wsBucket.Get([]byte(name)); raw != nil {
		return []byte(name), raw
	}
	var foundKey, foundVal []byte
	_ = wsBucket.ForEach(func(k, v []byte) error {
		if v == nil || foundKey != nil {
			return nil
		}
		if strings.EqualFold(string(k), canon) {
			foundKey = append([]byte(nil), k...)
			foundVal = v
		}
		return nil
	})
	return foundKey, foundVal
}

func cloneRequestData(rd domain.RequestData) domain.RequestData {
	cp := rd
	cp.Headers = copyStringMap(rd.Headers)
	if rd.Assert != nil {
		cp.Assert = append([]string(nil), rd.Assert...)
	}
	if rd.Capture != nil {
		cp.Capture = append([]string(nil), rd.Capture...)
	}
	if rd.Order != nil {
		v := *rd.Order
		cp.Order = &v
	}
	return cp
}

func cloneConnectionProfile(prof domain.ConnectionProfile) domain.ConnectionProfile {
	cp := prof
	cp.Headers = copyStringMap(prof.Headers)
	cp.Resolve = copyStringMap(prof.Resolve)
	if prof.Match.ExactOrigins != nil {
		cp.Match.ExactOrigins = append([]string(nil), prof.Match.ExactOrigins...)
	}
	if prof.Match.Hosts != nil {
		cp.Match.Hosts = append([]string(nil), prof.Match.Hosts...)
	}
	if prof.Match.PathPrefixes != nil {
		cp.Match.PathPrefixes = append([]string(nil), prof.Match.PathPrefixes...)
	}
	if prof.Auth != nil {
		a := *prof.Auth
		if prof.Auth.Scopes != nil {
			a.Scopes = append([]string(nil), prof.Auth.Scopes...)
		}
		cp.Auth = &a
	}
	if prof.TLS != nil {
		t := *prof.TLS
		if prof.TLS.CACertPEM != nil {
			t.CACertPEM = append([]byte(nil), prof.TLS.CACertPEM...)
		}
		cp.TLS = &t
	}
	return cp
}

func buildRequestSummary(collectionID, requestID string, rd domain.RequestData) domain.RequestSummary {
	headerNames := make([]string, 0, len(rd.Headers))
	for k := range rd.Headers {
		headerNames = append(headerNames, k)
	}
	sort.Strings(headerNames)

	envSet := make(map[string]struct{})
	extractVars(rd.URL, envSet)
	extractVars(rd.Body, envSet)
	extractVars(rd.BearerToken, envSet)
	extractVars(rd.BasicAuth, envSet)
	for _, v := range rd.Headers {
		extractVars(v, envSet)
	}

	var orderCopy *int
	if rd.Order != nil {
		v := *rd.Order
		orderCopy = &v
	}

	return domain.RequestSummary{
		CollectionID: collectionID,
		RequestID:    requestID,
		Method:       rd.Method,
		URLTemplate:  stripURLUserinfo(rd.URL),
		Description:  rd.Description,
		HeaderNames:  headerNames,
		RequiredEnvs: sortedKeys(envSet),
		Connection:   rd.Connection,
		Order:        orderCopy,
	}
}

func buildConnectionSummary(cp domain.ConnectionProfile) domain.ConnectionSummary {
	authType := ""
	if cp.Auth != nil {
		authType = cp.Auth.Type
	}
	origin := ""
	if u, err := url.Parse(cp.BaseURL); err == nil && u.Scheme != "" && u.Host != "" {
		origin = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	} else if len(cp.Match.ExactOrigins) > 0 {
		origin = cp.Match.ExactOrigins[0]
	}
	return domain.ConnectionSummary{
		Name:       cp.Name,
		BaseURL:    cp.BaseURL,
		Origin:     origin,
		AuthType:   authType,
		DefaultEnv: cp.DefaultEnv,
	}
}

func extractVars(s string, dst map[string]struct{}) {
	for _, match := range placeholderExtractRe.FindAllStringSubmatch(s, -1) {
		if len(match) > 1 {
			dst[match[1]] = struct{}{}
		}
	}
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortRequestSummaries(reqs []domain.RequestSummary) {
	sort.Slice(reqs, func(i, j int) bool {
		oi, oj := reqs[i].Order, reqs[j].Order
		switch {
		case oi != nil && oj != nil && *oi != *oj:
			return *oi < *oj
		case oi != nil && oj == nil:
			return true
		case oi == nil && oj != nil:
			return false
		default:
			return reqs[i].RequestID < reqs[j].RequestID
		}
	})
}

func stripURLUserinfo(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	if u.User != nil {
		u.User = nil
		return u.String()
	}
	return rawURL
}
