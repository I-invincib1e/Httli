// Package store provides bbolt persistence, envelope encryption, and JSONL audit logging.
package store

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/I-invincib1e/httli/internal/domain"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// MasterKeyEnvVar is the environment variable carrying the 256-bit vault KEK.
	MasterKeyEnvVar = "HTTLI_MASTER_KEY"
	// MasterKeySize is the required length in bytes (256 bits) for the KEK and workspace DEKs.
	MasterKeySize = chacha20poly1305.KeySize
	// DefaultKEKVersion is the initial key-encryption-key version.
	DefaultKEKVersion = 1
)

var (
	// ErrInvalidMasterKey indicates HTTLI_MASTER_KEY is missing, malformed, short, or weak.
	ErrInvalidMasterKey = errors.New("invalid or missing HTTLI_MASTER_KEY: expected 32-byte key")
	// ErrDecryptionFailed indicates envelope DEK unwrap or secret AEAD verification failed.
	ErrDecryptionFailed = errors.New("secret decryption failed")
)

// Vault manages envelope encryption using a validated 256-bit master KEK
// and per-workspace 256-bit DEKs with XChaCha20-Poly1305.
type Vault struct {
	masterKey  []byte
	masterAEAD cipher.AEAD
	kekVersion int
}

// NewVault constructs a Vault from a raw 32-byte master key using DefaultKEKVersion.
func NewVault(masterKey []byte) (*Vault, error) {
	return NewVaultWithVersion(masterKey, DefaultKEKVersion)
}

// NewVaultWithVersion constructs a Vault from a raw 32-byte master key and KEK version.
func NewVaultWithVersion(masterKey []byte, kekVersion int) (*Vault, error) {
	if err := validateKeyBytes(masterKey); err != nil {
		return nil, err
	}
	if kekVersion < 1 {
		return nil, fmt.Errorf("%w: kek version must be >= 1", domain.ErrValidation)
	}
	keyCopy := append([]byte(nil), masterKey...)
	aead, err := chacha20poly1305.NewX(keyCopy)
	if err != nil {
		wipeBytes(keyCopy)
		return nil, fmt.Errorf("%w: %v", ErrInvalidMasterKey, err)
	}
	return &Vault{
		masterKey:  keyCopy,
		masterAEAD: aead,
		kekVersion: kekVersion,
	}, nil
}

// NewVaultFromEnv initializes a Vault from HTTLI_MASTER_KEY, failing fast if missing or invalid.
func NewVaultFromEnv() (*Vault, error) {
	raw := os.Getenv(MasterKeyEnvVar)
	key, err := ParseMasterKey(raw)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(key)
	return NewVault(key)
}

// ParseMasterKey decodes and validates HTTLI_MASTER_KEY.
// Supported encodings: 64-char hex, 43/44-char base64, explicit hex:/base64:/raw: prefixes,
// or an unprefixed 32-byte non-hex raw key. Missing, short (<32 bytes), or weak keys fail fast.
func ParseMasterKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: key is empty", ErrInvalidMasterKey)
	}

	var decoded []byte
	var err error

	switch {
	case strings.HasPrefix(trimmed, "hex:"):
		decoded, err = hex.DecodeString(strings.TrimSpace(strings.TrimPrefix(trimmed, "hex:")))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid hex encoding", ErrInvalidMasterKey)
		}
	case strings.HasPrefix(trimmed, "base64:"):
		decoded, err = decodeBase64Key(strings.TrimSpace(strings.TrimPrefix(trimmed, "base64:")))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid base64 encoding", ErrInvalidMasterKey)
		}
	case strings.HasPrefix(trimmed, "raw:"):
		decoded = []byte(strings.TrimPrefix(trimmed, "raw:"))
	case len(trimmed) == MasterKeySize*2 && isHexString(trimmed):
		decoded, err = hex.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid hex encoding", ErrInvalidMasterKey)
		}
	case len(trimmed) == 43 || len(trimmed) == 44:
		decoded, err = decodeBase64Key(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid base64 encoding", ErrInvalidMasterKey)
		}
	case len(trimmed) == MasterKeySize:
		// Reject 32-char pure hex strings because 32 hex chars only carry 16 bytes (128 bits) of key material.
		if isHexString(trimmed) {
			return nil, fmt.Errorf("%w: 32-char hex string represents 16 bytes (<32 bytes); use 64 hex chars or 44-char base64", ErrInvalidMasterKey)
		}
		decoded = []byte(trimmed)
	default:
		return nil, fmt.Errorf("%w: unsupported key length or encoding (%d chars)", ErrInvalidMasterKey, len(trimmed))
	}

	if err := validateKeyBytes(decoded); err != nil {
		wipeBytes(decoded)
		return nil, err
	}
	return decoded, nil
}

// GenerateMasterKey generates a cryptographically random 32-byte key encoded as standard base64.
// It is provided for explicit provisioning tools/tests and is never called as a startup fallback.
func GenerateMasterKey() (string, error) {
	b := make([]byte, MasterKeySize)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	defer wipeBytes(b)
	return base64.StdEncoding.EncodeToString(b), nil
}

// KEKVersion returns the active key-encryption-key version.
func (v *Vault) KEKVersion() int {
	return v.kekVersion
}

// DeriveSubkey derives a domain-separated 32-byte subkey using HMAC-SHA256.
func (v *Vault) DeriveSubkey(purpose string) ([]byte, error) {
	if v == nil || len(v.masterKey) != MasterKeySize {
		return nil, ErrInvalidMasterKey
	}
	if strings.TrimSpace(purpose) == "" {
		return nil, fmt.Errorf("%w: subkey purpose is required", domain.ErrValidation)
	}
	mac := hmac.New(sha256.New, v.masterKey)
	_, _ = mac.Write([]byte(purpose))
	return mac.Sum(nil), nil
}

// WithNewDEK generates an ephemeral 256-bit workspace DEK inside a fixed stack/heap array,
// invokes fn, and zeroes the DEK bytes before returning.
func (v *Vault) WithNewDEK(fn func(dek *[MasterKeySize]byte) error) error {
	if fn == nil {
		return fmt.Errorf("%w: DEK callback is required", domain.ErrValidation)
	}
	var dek [MasterKeySize]byte
	defer func() {
		wipeBytes(dek[:])
		runtime.KeepAlive(&dek)
	}()
	if _, err := io.ReadFull(rand.Reader, dek[:]); err != nil {
		return fmt.Errorf("generate dek: %w", err)
	}
	return fn(&dek)
}

// WrapDEK encrypts a workspace DEK using the master KEK with AAD bound to workspaceID and kekVersion.
// When kekVersion < 1, the Vault's active KEK version is used.
func (v *Vault) WrapDEK(workspaceID string, dek []byte, kekVersion int) ([]byte, error) {
	if v == nil || v.masterAEAD == nil {
		return nil, ErrInvalidMasterKey
	}
	if kekVersion < 1 {
		kekVersion = v.kekVersion
	}
	return v.WrapDEKWithVersion(workspaceID, dek, kekVersion)
}

// WrapDEKWithVersion encrypts a workspace DEK under an explicit positive kekVersion.
func (v *Vault) WrapDEKWithVersion(workspaceID string, dek []byte, kekVersion int) ([]byte, error) {
	if v == nil || v.masterAEAD == nil {
		return nil, ErrInvalidMasterKey
	}
	if strings.TrimSpace(workspaceID) == "" {
		return nil, fmt.Errorf("%w: workspace_id is required", domain.ErrValidation)
	}
	if len(dek) != MasterKeySize {
		return nil, fmt.Errorf("%w: DEK must be %d bytes", domain.ErrValidation, MasterKeySize)
	}
	if kekVersion < 1 {
		return nil, fmt.Errorf("%w: kek version must be >= 1", domain.ErrValidation)
	}

	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("wrap dek nonce: %w", err)
	}
	out := make([]byte, 0, len(nonce)+len(dek)+v.masterAEAD.Overhead())
	out = append(out, nonce...)
	out = v.masterAEAD.Seal(out, nonce, dek, dekWrapAAD(workspaceID, kekVersion))
	return out, nil
}

// WithDEK decrypts a workspace's wrapped DEK directly into a fixed array, invokes fn with a
// borrow-scoped pointer to that DEK, and unconditionally zeroes the array on return.
func (v *Vault) WithDEK(workspaceID string, wrappedDEK []byte, kekVersion int, fn func(dek *[MasterKeySize]byte) error) error {
	if v == nil || v.masterAEAD == nil {
		return ErrInvalidMasterKey
	}
	if fn == nil {
		return fmt.Errorf("%w: DEK callback is required", domain.ErrValidation)
	}
	if strings.TrimSpace(workspaceID) == "" {
		return fmt.Errorf("%w: workspace_id is required", domain.ErrValidation)
	}
	if kekVersion < 1 {
		kekVersion = v.kekVersion
	}
	if len(wrappedDEK) <= chacha20poly1305.NonceSizeX {
		return fmt.Errorf("%w: malformed wrapped DEK", ErrDecryptionFailed)
	}

	nonce := wrappedDEK[:chacha20poly1305.NonceSizeX]
	ct := wrappedDEK[chacha20poly1305.NonceSizeX:]

	var dek [MasterKeySize]byte
	var opened []byte
	defer func() {
		wipeBytes(opened)
		wipeBytes(dek[:])
		runtime.KeepAlive(&dek)
	}()

	var err error
	opened, err = v.masterAEAD.Open(dek[:0], nonce, ct, dekWrapAAD(workspaceID, kekVersion))
	if err != nil {
		return fmt.Errorf("%w: unwrap DEK: %v", ErrDecryptionFailed, err)
	}
	if len(opened) != MasterKeySize {
		return fmt.Errorf("%w: unwrapped DEK invalid size", ErrDecryptionFailed)
	}
	return fn(&dek)
}

// SecretAAD builds the strict XChaCha20-Poly1305 AAD binding ciphertext to its exact slot.
func SecretAAD(workspaceID, scope, ownerUserID, envName, key string) []byte {
	return []byte(workspaceID + "|" + scope + "|" + ownerUserID + "|" + envName + "|" + key)
}

// EncryptWithDEK encrypts a secret value using XChaCha20-Poly1305 and strict slot AAD.
func EncryptWithDEK(dek []byte, workspaceID, scope, ownerUserID, envName, key, plaintext string) (ciphertext, nonce []byte, err error) {
	if len(dek) != MasterKeySize {
		return nil, nil, fmt.Errorf("%w: DEK must be %d bytes", domain.ErrValidation, MasterKeySize)
	}
	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("secret nonce: %w", err)
	}
	aad := SecretAAD(workspaceID, scope, ownerUserID, envName, key)
	ciphertext = aead.Seal(nil, nonce, []byte(plaintext), aad)
	return ciphertext, nonce, nil
}

// DecryptWithDEK decrypts a secret value using XChaCha20-Poly1305 and verifies its strict slot AAD.
func DecryptWithDEK(dek []byte, workspaceID, scope, ownerUserID, envName, key string, ciphertext, nonce []byte) (string, error) {
	if len(dek) != MasterKeySize {
		return "", fmt.Errorf("%w: invalid DEK", ErrDecryptionFailed)
	}
	if len(nonce) != chacha20poly1305.NonceSizeX || len(ciphertext) == 0 {
		return "", fmt.Errorf("%w: invalid nonce or ciphertext", ErrDecryptionFailed)
	}
	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	aad := SecretAAD(workspaceID, scope, ownerUserID, envName, key)
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	out := string(pt)
	wipeBytes(pt)
	return out, nil
}

// EncryptEnvVar encrypts a secret EnvVarRecord under the workspace's wrapped DEK and clears PlainValue.
func (v *Vault) EncryptEnvVar(ws domain.Workspace, rec domain.EnvVarRecord) (domain.EnvVarRecord, error) {
	out := rec
	if !out.IsSecret {
		out.Ciphertext = nil
		out.Nonce = nil
		return out, nil
	}
	kekVer := ws.KEKVersion
	if kekVer < 1 {
		kekVer = v.kekVersion
	}
	var ct, nonce []byte
	if err := v.WithDEK(ws.ID, ws.WrappedDEK, kekVer, func(dek *[MasterKeySize]byte) error {
		var eErr error
		ct, nonce, eErr = EncryptWithDEK(dek[:], out.WorkspaceID, out.Scope, out.OwnerUserID, out.EnvName, out.Key, out.PlainValue)
		return eErr
	}); err != nil {
		return domain.EnvVarRecord{}, err
	}
	out.Ciphertext = ct
	out.Nonce = nonce
	out.KeyVersion = kekVer
	out.PlainValue = ""
	return out, nil
}

// DecryptEnvVar decrypts a secret EnvVarRecord under the workspace's wrapped DEK and populates PlainValue.
func (v *Vault) DecryptEnvVar(ws domain.Workspace, rec domain.EnvVarRecord) (domain.EnvVarRecord, error) {
	out := rec
	if !out.IsSecret {
		return out, nil
	}
	// Always unwrap the workspace DEK using the workspace's current KEKVersion so
	// master KEK rotations preserve decryption of existing secrets without re-encrypting every env row.
	kekVer := ws.KEKVersion
	if kekVer < 1 {
		kekVer = out.KeyVersion
	}
	if kekVer < 1 {
		kekVer = v.kekVersion
	}
	var pt string
	if err := v.WithDEK(ws.ID, ws.WrappedDEK, kekVer, func(dek *[MasterKeySize]byte) error {
		var dErr error
		pt, dErr = DecryptWithDEK(dek[:], out.WorkspaceID, out.Scope, out.OwnerUserID, out.EnvName, out.Key, out.Ciphertext, out.Nonce)
		return dErr
	}); err != nil {
		return domain.EnvVarRecord{}, err
	}
	out.PlainValue = pt
	out.Ciphertext = append([]byte(nil), rec.Ciphertext...)
	out.Nonce = append([]byte(nil), rec.Nonce...)
	return out, nil
}

func dekWrapAAD(workspaceID string, kekVersion int) []byte {
	return []byte("httli-dek-v1|" + workspaceID + "|" + strconv.Itoa(kekVersion))
}

func validateKeyBytes(key []byte) error {
	if len(key) != MasterKeySize {
		return fmt.Errorf("%w: got %d bytes, want %d bytes", ErrInvalidMasterKey, len(key), MasterKeySize)
	}
	first := key[0]
	allSame := true
	for _, b := range key[1:] {
		if b != first {
			allSame = false
			break
		}
	}
	if allSame {
		return fmt.Errorf("%w: weak repeated-byte key rejected", ErrInvalidMasterKey)
	}
	return nil
}

func decodeBase64Key(s string) ([]byte, error) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil && len(b) == MasterKeySize {
			return b, nil
		}
	}
	return nil, errors.New("not a 32-byte base64 key")
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func wipeBytes(b []byte) {
	clear(b)
}
