package workspace

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	sessionEnvelopeVersion = 1
	sessionCipherName      = "xchacha20poly1305"
	masterKeyEnvVar        = "HTTLI_MASTER_KEY"
)

// ErrMasterKeyRequired is returned when persistent encrypted session storage is requested
// without an available HTTLI_MASTER_KEY, caller-provided key, or OS keyring hook.
var ErrMasterKeyRequired = errors.New("master key required for persistent session cache (set HTTLI_MASTER_KEY or configure keyring)")

// KeyringGetFunc retrieves a master key from an OS keyring for the given workspace ID.
type KeyringGetFunc func(workspaceID string) ([]byte, error)

// SessionStoreOptions configures an encrypted workspace session/capture cache.
type SessionStoreOptions struct {
	Workspace          *Workspace
	WorkspaceID        string
	SessionsPath       string
	MasterKey          []byte
	KeyringGet         KeyringGetFunc
	EnvLookup          func(string) (string, bool)
	DisableEnvKey      bool
	RequirePersistence bool
	Now                func() time.Time
}

type encryptedSessionsEnvelope struct {
	Version    int    `json:"version"`
	Cipher     string `json:"cipher"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

type sessionPayload struct {
	Records map[string]domain.SessionRecord `json:"records"`
}

// SessionStore manages encrypted per-user, per-origin, per-connection session and capture state.
// When no master key is available (e.g. headless environments without HTTLI_MASTER_KEY or keyring),
// it fails closed on disk persistence and operates strictly in-memory (InMemoryOnly == true).
type SessionStore struct {
	InMemoryOnly bool
	Path         string
	WorkspaceID  string

	mu      sync.RWMutex
	aead    cipher.AEAD
	aad     []byte
	records map[string]domain.SessionRecord
	now     func() time.Time
}

// OpenSessionStore initializes a SessionStore.
// If no master key is configured via opts.MasterKey, HTTLI_MASTER_KEY, or opts.KeyringGet,
// it falls back strictly to InMemoryOnly mode (unless opts.RequirePersistence is true, in which case it fails closed).
func OpenSessionStore(opts SessionStoreOptions) (*SessionStore, error) {
	wsID := strings.TrimSpace(opts.WorkspaceID)
	sessionsPath := strings.TrimSpace(opts.SessionsPath)
	if opts.Workspace != nil {
		if wsID == "" {
			wsID = opts.Workspace.ID
		}
		if sessionsPath == "" {
			sessionsPath = opts.Workspace.SessionsPath()
		}
	}
	if wsID == "" {
		return nil, fmt.Errorf("%w: workspace_id is required", domain.ErrValidation)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	rawKey := resolveMasterKey(wsID, opts)
	if len(rawKey) == 0 {
		if opts.RequirePersistence {
			return nil, ErrMasterKeyRequired
		}
		return &SessionStore{
			InMemoryOnly: true,
			WorkspaceID:  wsID,
			records:      make(map[string]domain.SessionRecord),
			now:          nowFn,
		}, nil
	}
	defer zeroBytes(rawKey)

	if sessionsPath == "" {
		return nil, fmt.Errorf("%w: sessions.enc path is required for persistent session store", domain.ErrValidation)
	}

	aead, aad, err := buildSessionAEAD(wsID, rawKey)
	if err != nil {
		return nil, err
	}

	store := &SessionStore{
		InMemoryOnly: false,
		Path:         sessionsPath,
		WorkspaceID:  wsID,
		aead:         aead,
		aad:          aad,
		records:      make(map[string]domain.SessionRecord),
		now:          nowFn,
	}

	if err := store.loadFromDiskLocked(); err != nil {
		return nil, err
	}
	return store, nil
}

// IsInMemoryOnly reports whether the session store is operating strictly in-memory without disk persistence.
func (s *SessionStore) IsInMemoryOnly() bool {
	return s == nil || s.InMemoryOnly
}

// Put stores or updates a session record keyed strictly by (WorkspaceID, EnvName, UserID, ConnectionName, Origin).
func (s *SessionStore) Put(record domain.SessionRecord) error {
	if s == nil {
		return errors.New("session store is nil")
	}
	normKey, canonKey, err := s.normalizeAndCheckKey(record.Key)
	if err != nil {
		return err
	}

	cp := cloneSessionRecord(record)
	cp.Key = normKey
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = s.now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.InMemoryOnly {
		s.records[canonKey] = cp
		return nil
	}

	err = UpdateFileLocked(s.Path, func(existing []byte) ([]byte, error) {
		records, err := s.decodeExistingBytes(existing)
		if err != nil {
			return nil, err
		}
		records[canonKey] = cp
		encoded, err := s.encryptRecords(records)
		if err != nil {
			return nil, err
		}
		s.records = records
		return encoded, nil
	})
	return err
}

// Get retrieves a session record matching the exact SessionKey tuple.
// Returns domain.ErrNotFound if no matching non-expired record exists.
func (s *SessionStore) Get(key domain.SessionKey) (*domain.SessionRecord, error) {
	if s == nil {
		return nil, errors.New("session store is nil")
	}
	normKey, canonKey, err := s.normalizeAndCheckKey(key)
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	records := s.records
	if !s.InMemoryOnly {
		diskRecords, err := s.readRecordsFromDisk()
		if err != nil {
			return nil, err
		}
		records = diskRecords
	}

	rec, ok := records[canonKey]
	if !ok || rec.Key != normKey {
		return nil, domain.ErrNotFound
	}
	if !rec.ExpiresAt.IsZero() && !s.now().Before(rec.ExpiresAt) {
		return nil, domain.ErrNotFound
	}
	cp := cloneSessionRecord(rec)
	return &cp, nil
}

// Delete removes a single session record matching key.
func (s *SessionStore) Delete(key domain.SessionKey) error {
	if s == nil {
		return errors.New("session store is nil")
	}
	_, canonKey, err := s.normalizeAndCheckKey(key)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.InMemoryOnly {
		delete(s.records, canonKey)
		return nil
	}

	return UpdateFileLocked(s.Path, func(existing []byte) ([]byte, error) {
		records, err := s.decodeExistingBytes(existing)
		if err != nil {
			return nil, err
		}
		delete(records, canonKey)
		encoded, err := s.encryptRecords(records)
		if err != nil {
			return nil, err
		}
		s.records = records
		return encoded, nil
	})
}

// ClearUser removes all session records belonging to userID within workspaceID.
func (s *SessionStore) ClearUser(workspaceID, userID string) error {
	if s == nil {
		return errors.New("session store is nil")
	}
	wsID := strings.TrimSpace(workspaceID)
	uid := strings.TrimSpace(userID)
	if wsID == "" || uid == "" {
		return fmt.Errorf("%w: workspace_id and user_id are required", domain.ErrValidation)
	}
	if wsID != s.WorkspaceID {
		return fmt.Errorf("%w: workspace mismatch", domain.ErrForbidden)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	filterOut := func(recs map[string]domain.SessionRecord) {
		for k, rec := range recs {
			if rec.Key.WorkspaceID == wsID && rec.Key.UserID == uid {
				delete(recs, k)
			}
		}
	}

	if s.InMemoryOnly {
		filterOut(s.records)
		return nil
	}

	return UpdateFileLocked(s.Path, func(existing []byte) ([]byte, error) {
		records, err := s.decodeExistingBytes(existing)
		if err != nil {
			return nil, err
		}
		filterOut(records)
		encoded, err := s.encryptRecords(records)
		if err != nil {
			return nil, err
		}
		s.records = records
		return encoded, nil
	})
}

// Persist explicitly flushes the in-memory session cache to encrypted disk storage.
// When operating in InMemoryOnly mode, Persist fails closed with ErrMasterKeyRequired.
func (s *SessionStore) Persist() error {
	if s == nil {
		return errors.New("session store is nil")
	}
	if s.InMemoryOnly {
		return ErrMasterKeyRequired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return WithExclusiveLock(s.Path, func() error {
		encoded, err := s.encryptRecords(s.records)
		if err != nil {
			return err
		}
		return AtomicWriteFileUnlocked(s.Path, encoded)
	})
}

// Len returns the number of cached session records currently held in memory.
func (s *SessionStore) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}

func (s *SessionStore) loadFromDiskLocked() error {
	records, err := s.readRecordsFromDisk()
	if err != nil {
		return err
	}
	s.records = records
	return nil
}

func (s *SessionStore) readRecordsFromDisk() (map[string]domain.SessionRecord, error) {
	data, err := ReadFileLocked(s.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return make(map[string]domain.SessionRecord), nil
		}
		return nil, err
	}
	return s.decodeExistingBytes(data)
}

func (s *SessionStore) decodeExistingBytes(data []byte) (map[string]domain.SessionRecord, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return make(map[string]domain.SessionRecord), nil
	}
	var env encryptedSessionsEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("decode encrypted session envelope: %w", err)
	}
	if env.Version != sessionEnvelopeVersion || env.Cipher != sessionCipherName {
		return nil, fmt.Errorf("unsupported session envelope version=%d cipher=%q", env.Version, env.Cipher)
	}
	if len(env.Nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("invalid session nonce length")
	}

	plaintext, err := s.aead.Open(nil, env.Nonce, env.Ciphertext, s.aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt session cache: %w", err)
	}
	defer zeroBytes(plaintext)

	var payload sessionPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("decode decrypted session payload: %w", err)
	}
	if payload.Records == nil {
		payload.Records = make(map[string]domain.SessionRecord)
	}
	return payload.Records, nil
}

func (s *SessionStore) encryptRecords(records map[string]domain.SessionRecord) ([]byte, error) {
	payload := sessionPayload{Records: records}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal session payload: %w", err)
	}
	defer zeroBytes(plaintext)

	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := s.aead.Seal(nil, nonce, plaintext, s.aad)
	env := encryptedSessionsEnvelope{
		Version:    sessionEnvelopeVersion,
		Cipher:     sessionCipherName,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func (s *SessionStore) normalizeAndCheckKey(key domain.SessionKey) (domain.SessionKey, string, error) {
	norm, err := ValidateSessionKey(key)
	if err != nil {
		return domain.SessionKey{}, "", err
	}
	if s.WorkspaceID != "" && norm.WorkspaceID != s.WorkspaceID {
		return domain.SessionKey{}, "", fmt.Errorf("%w: session workspace_id %q does not match store workspace %q",
			domain.ErrForbidden, norm.WorkspaceID, s.WorkspaceID)
	}
	return norm, canonicalSessionKey(norm), nil
}

// ValidateSessionKey enforces strict presence and normalization of all 5 SessionKey isolation components.
func ValidateSessionKey(key domain.SessionKey) (domain.SessionKey, error) {
	norm := domain.SessionKey{
		WorkspaceID:    strings.TrimSpace(key.WorkspaceID),
		EnvName:        strings.TrimSpace(key.EnvName),
		UserID:         strings.TrimSpace(key.UserID),
		ConnectionName: strings.TrimSpace(key.ConnectionName),
		Origin:         strings.TrimSpace(key.Origin),
	}
	if norm.WorkspaceID == "" {
		return domain.SessionKey{}, fmt.Errorf("%w: session workspace_id is required", domain.ErrValidation)
	}
	if norm.EnvName == "" {
		return domain.SessionKey{}, fmt.Errorf("%w: session env_name is required", domain.ErrValidation)
	}
	if norm.UserID == "" {
		return domain.SessionKey{}, fmt.Errorf("%w: session user_id is required", domain.ErrValidation)
	}
	if norm.ConnectionName == "" {
		return domain.SessionKey{}, fmt.Errorf("%w: session connection_name is required", domain.ErrValidation)
	}
	if norm.Origin == "" {
		return domain.SessionKey{}, fmt.Errorf("%w: session origin is required", domain.ErrValidation)
	}

	normOrigin, err := normalizeOrigin(norm.Origin)
	if err != nil {
		return domain.SessionKey{}, err
	}
	norm.Origin = normOrigin
	return norm, nil
}

func normalizeOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: invalid session origin %q: %v", domain.ErrValidation, raw, err)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: session origin must not contain credentials", domain.ErrValidation)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("%w: session origin %q must include scheme and host", domain.ErrValidation, raw)
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

// canonicalSessionKey produces an unambiguous, collision-free length-prefixed encoding of all 5 SessionKey fields.
func canonicalSessionKey(k domain.SessionKey) string {
	return fmt.Sprintf("%d:%s|%d:%s|%d:%s|%d:%s|%d:%s",
		len(k.WorkspaceID), k.WorkspaceID,
		len(k.EnvName), k.EnvName,
		len(k.UserID), k.UserID,
		len(k.ConnectionName), k.ConnectionName,
		len(k.Origin), k.Origin,
	)
}

func resolveMasterKey(wsID string, opts SessionStoreOptions) []byte {
	if trimmed := bytes.TrimSpace(opts.MasterKey); len(trimmed) > 0 {
		cp := make([]byte, len(trimmed))
		copy(cp, trimmed)
		return cp
	}
	if !opts.DisableEnvKey {
		lookup := opts.EnvLookup
		if lookup == nil {
			lookup = os.LookupEnv
		}
		if raw, ok := lookup(masterKeyEnvVar); ok {
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				return []byte(trimmed)
			}
		}
	}
	if opts.KeyringGet != nil {
		if k, err := opts.KeyringGet(wsID); err == nil {
			if trimmed := bytes.TrimSpace(k); len(trimmed) > 0 {
				cp := make([]byte, len(trimmed))
				copy(cp, trimmed)
				return cp
			}
		}
	}
	return nil
}

func buildSessionAEAD(wsID string, rawKey []byte) (cipher.AEAD, []byte, error) {
	info := []byte("httli.sessions.v1:" + wsID)
	r := hkdf.New(sha256.New, rawKey, nil, info)
	derived := make([]byte, chacha20poly1305.KeySize)
	defer zeroBytes(derived)

	if _, err := io.ReadFull(r, derived); err != nil {
		return nil, nil, fmt.Errorf("derive session encryption key: %w", err)
	}
	aead, err := chacha20poly1305.NewX(derived)
	if err != nil {
		return nil, nil, fmt.Errorf("init session AEAD cipher: %w", err)
	}
	return aead, info, nil
}

func cloneSessionRecord(r domain.SessionRecord) domain.SessionRecord {
	cp := r
	if r.CapturedVars != nil {
		cp.CapturedVars = make(map[string]string, len(r.CapturedVars))
		for k, v := range r.CapturedVars {
			cp.CapturedVars[k] = v
		}
	}
	return cp
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
