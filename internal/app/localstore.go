package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/workspace"
)

var (
	safeEnvNameRe     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	varPlaceholderRe  = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_]+)\s*\}\}`)
	blockedProcessEnv = map[string]bool{
		"HTTLI_MASTER_KEY":    true,
		"HTTLI_ALLOWED_HOSTS": true,
		"HTTP_PROXY":          true,
		"HTTPS_PROXY":         true,
		"ALL_PROXY":           true,
		"NO_PROXY":            true,
	}
)

// RequestStore extends domain.WorkspaceStore with raw collection request and connection profile lookups
// needed by CollectionRunner. Both *store.BoltStore and *LocalStore implement RequestStore.
type RequestStore interface {
	domain.WorkspaceStore
	GetCollectionRequest(ctx context.Context, workspaceID, collectionID, requestID string) (*domain.RequestData, error)
	GetConnection(ctx context.Context, workspaceID, name string) (*domain.ConnectionProfile, error)
}

// LocalStoreOptions configures a read-only workspace-backed RequestStore (used by httli mcp and local runner).
type LocalStoreOptions struct {
	Workspace       *workspace.Workspace
	DefaultEnv      string
	AllowProcessEnv bool
}

// LocalStore adapts a local .httli workspace directory (collections.json, connections.json, .env*)
// into a domain.WorkspaceStore + RequestStore without exposing server-only write operations.
type LocalStore struct {
	ws              *workspace.Workspace
	workDir         string
	defaultEnv      string
	allowProcessEnv bool

	mu            sync.RWMutex
	secretValues  map[string]struct{}
	secretVer     atomic.Uint64
	cachedEnvVars map[string][]domain.EnvVarRecord
}

var (
	_ domain.WorkspaceStore = (*LocalStore)(nil)
	_ RequestStore          = (*LocalStore)(nil)
)

// NewLocalStore constructs a LocalStore for ws and preloads default environment secrets cleanly
// so redact.Scrubber knows every secret value from startup.
func NewLocalStore(opts LocalStoreOptions) (*LocalStore, error) {
	ws := opts.Workspace
	if ws == nil {
		var err error
		ws, err = storage.ResolveWorkspace()
		if err != nil {
			return nil, err
		}
	}
	workDir := ws.Root
	if filepath.Base(workDir) == ".httli" {
		workDir = filepath.Dir(workDir)
	}
	ls := &LocalStore{
		ws:              ws,
		workDir:         workDir,
		defaultEnv:      strings.TrimSpace(opts.DefaultEnv),
		allowProcessEnv: opts.AllowProcessEnv,
		secretValues:    make(map[string]struct{}),
		cachedEnvVars:   make(map[string][]domain.EnvVarRecord),
	}
	if err := ls.PreloadEnv(ls.defaultEnv); err != nil {
		return nil, err
	}
	return ls, nil
}

// Workspace returns the underlying resolved local workspace.
func (s *LocalStore) Workspace() *workspace.Workspace {
	return s.ws
}

// PreloadEnv loads and tracks env vars (and secrets for Scrubbing) for envName into memory.
func (s *LocalStore) PreloadEnv(envName string) error {
	envKey := strings.TrimSpace(envName)
	if envKey == "" {
		envKey = "default"
	}
	if envKey != "default" && !safeEnvNameRe.MatchString(envKey) {
		return fmt.Errorf("%w: invalid environment name %q", domain.ErrValidation, envName)
	}

	dotEnvName := envKey
	if envKey == "default" {
		dotEnvName = ""
	}
	scope := runtime.NewEnvScope(
		domain.SecurityPolicy{
			Mode:            domain.ModeCLI,
			AllowLocalFiles: true,
			AllowProcessEnv: false,
		},
		runtime.WithEnvWorkDir(s.workDir),
	)
	if err := scope.LoadDotEnv(dotEnvName); err != nil {
		return err
	}

	snapshot := scope.Snapshot()
	records := make([]domain.EnvVarRecord, 0, len(snapshot))
	seenKeys := make(map[string]struct{}, len(snapshot))
	for k, v := range snapshot {
		isSec := config.IsSensitiveEnvKey(k)
		seenKeys[k] = struct{}{}
		records = append(records, domain.EnvVarRecord{
			WorkspaceID: s.ws.ID,
			EnvName:     envKey,
			Scope:       domain.ScopeShared,
			Key:         k,
			IsSecret:    isSec,
			PlainValue:  v,
		})
	}

	// Only pull explicitly referenced placeholder/ref process env keys when AllowProcessEnv is opted in at startup.
	if s.allowProcessEnv {
		for k := range s.collectReferencedVarNames() {
			if _, already := seenKeys[k]; already || blockedProcessEnv[strings.ToUpper(k)] {
				continue
			}
			if val, ok := os.LookupEnv(k); ok {
				isSec := config.IsSensitiveEnvKey(k)
				seenKeys[k] = struct{}{}
				records = append(records, domain.EnvVarRecord{
					WorkspaceID: s.ws.ID,
					EnvName:     envKey,
					Scope:       domain.ScopeShared,
					Key:         k,
					IsSecret:    isSec,
					PlainValue:  val,
				})
			}
		}
	}

	sort.Slice(records, func(i, j int) bool { return records[i].Key < records[j].Key })

	s.mu.Lock()
	defer s.mu.Unlock()
	s.cachedEnvVars[envKey] = records
	for _, rec := range records {
		if rec.IsSecret && strings.TrimSpace(rec.PlainValue) != "" {
			s.secretValues[rec.PlainValue] = struct{}{}
		}
	}
	s.secretVer.Add(1)
	return nil
}

// SecretVersion returns a monotonic revision counter for redact.Scrubber cache invalidation.
func (s *LocalStore) SecretVersion() uint64 {
	return s.secretVer.Load()
}

// SecretValues implements redact.SecretProvider by returning all non-empty tracked secret values.
func (s *LocalStore) SecretValues() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.secretValues) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.secretValues))
	for v := range s.secretValues {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func (s *LocalStore) collectReferencedVarNames() map[string]struct{} {
	keys := make(map[string]struct{})
	if col, err := s.loadCollections(); err == nil {
		for _, rd := range col.Requests {
			extractPlaceholders(rd.URL, keys)
			extractPlaceholders(rd.Body, keys)
			extractPlaceholders(rd.BearerToken, keys)
			extractPlaceholders(rd.BasicAuth, keys)
			for _, v := range rd.Headers {
				extractPlaceholders(v, keys)
			}
		}
	}
	if cf, err := s.loadConnections(); err == nil {
		for _, prof := range cf.Connections {
			if prof.Auth != nil {
				for _, ref := range []string{prof.Auth.TokenRef, prof.Auth.BasicRef, prof.Auth.ClientIDRef, prof.Auth.ClientSecretRef} {
					if r := strings.TrimSpace(ref); r != "" {
						keys[r] = struct{}{}
					}
				}
			}
			for _, v := range prof.Headers {
				extractPlaceholders(v, keys)
			}
		}
	}
	return keys
}

func (s *LocalStore) checkWorkspaceID(workspaceID string) error {
	trimmed := strings.TrimSpace(workspaceID)
	if trimmed == "" || trimmed == "default" || trimmed == s.ws.ID {
		return nil
	}
	return domain.ErrNotFound
}

func (s *LocalStore) loadCollections() (domain.CollectionStorage, error) {
	path := s.ws.CollectionsPath()
	data, err := workspace.ReadFileLocked(path)
	if err != nil {
		if os.IsNotExist(err) {
			return domain.CollectionStorage{Requests: make(map[string]domain.RequestData)}, nil
		}
		return domain.CollectionStorage{}, err
	}
	col, err := parseCollectionStorageBytes(data)
	if err != nil {
		return domain.CollectionStorage{}, err
	}
	return col, nil
}

func (s *LocalStore) loadConnections() (*domain.ConnectionsFile, error) {
	cf, err := conn.LoadConnectionsFile(s.ws.ConnectionsPath())
	if err != nil {
		if os.IsNotExist(err) {
			return &domain.ConnectionsFile{Connections: make(map[string]domain.ConnectionProfile)}, nil
		}
		return nil, err
	}
	return cf, nil
}

func (s *LocalStore) CreateUser(context.Context, domain.User) error { return domain.ErrForbidden }
func (s *LocalStore) GetUserByID(context.Context, string) (*domain.User, error) {
	return nil, domain.ErrNotFound
}
func (s *LocalStore) GetUserByUsername(context.Context, string) (*domain.User, error) {
	return nil, domain.ErrNotFound
}
func (s *LocalStore) GetUserByOIDC(context.Context, string, string) (*domain.User, error) {
	return nil, domain.ErrNotFound
}
func (s *LocalStore) CreateWorkspace(context.Context, domain.Workspace) error {
	return domain.ErrForbidden
}

func (s *LocalStore) GetWorkspace(_ context.Context, idOrSlug string) (*domain.Workspace, error) {
	if err := s.checkWorkspaceID(idOrSlug); err != nil {
		return nil, err
	}
	return &domain.Workspace{
		ID:   s.ws.ID,
		Slug: filepath.Base(s.ws.Root),
		Name: s.ws.Root,
	}, nil
}

func (s *LocalStore) SetEnvMembership(context.Context, domain.EnvMembership) error {
	return domain.ErrForbidden
}
func (s *LocalStore) GetEnvRole(context.Context, string, string, string) (string, error) {
	return domain.RoleRunner, nil
}
func (s *LocalStore) CreateToken(context.Context, domain.TokenRecord) error {
	return domain.ErrForbidden
}
func (s *LocalStore) GetTokenByHash(context.Context, string) (*domain.TokenRecord, error) {
	return nil, domain.ErrNotFound
}
func (s *LocalStore) RevokeToken(context.Context, string) error { return domain.ErrForbidden }
func (s *LocalStore) PutEnvVar(context.Context, domain.EnvVarRecord) error {
	return domain.ErrForbidden
}
func (s *LocalStore) DeleteEnvVar(context.Context, string, string, string, string, string, int64) error {
	return domain.ErrForbidden
}

func (s *LocalStore) GetEnvVar(_ context.Context, workspaceID, envName, scope, ownerUserID, key string) (*domain.EnvVarRecord, error) {
	if err := s.checkWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	vars, err := s.ListEnvVars(context.Background(), workspaceID, envName)
	if err != nil {
		return nil, err
	}
	for _, v := range vars {
		if v.Key == key && (scope == "" || v.Scope == scope) {
			cp := v
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *LocalStore) ListEnvVars(_ context.Context, workspaceID, envName string) ([]domain.EnvVarRecord, error) {
	if err := s.checkWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	envKey := strings.TrimSpace(envName)
	if envKey == "" || envKey == "*" {
		envKey = "default"
	}

	s.mu.RLock()
	cached, ok := s.cachedEnvVars[envKey]
	s.mu.RUnlock()
	if !ok {
		if err := s.PreloadEnv(envKey); err != nil {
			return nil, err
		}
		s.mu.RLock()
		cached = s.cachedEnvVars[envKey]
		s.mu.RUnlock()
	}
	out := make([]domain.EnvVarRecord, len(cached))
	copy(out, cached)
	return out, nil
}

func (s *LocalStore) ListCollections(_ context.Context, workspaceID string) ([]domain.CollectionSummary, error) {
	if err := s.checkWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	col, err := s.loadCollections()
	if err != nil {
		return nil, err
	}

	byCol := make(map[string][]domain.RequestSummary)
	colEnvs := make(map[string]map[string]struct{})
	for fullName, rd := range col.Requests {
		colID, reqID := SplitCollectionRequestName(fullName)
		rs := buildRequestSummaryFromData(colID, reqID, rd)
		byCol[colID] = append(byCol[colID], rs)
		if colEnvs[colID] == nil {
			colEnvs[colID] = make(map[string]struct{})
		}
		for _, env := range rs.RequiredEnvs {
			colEnvs[colID][env] = struct{}{}
		}
	}

	colIDs := make([]string, 0, len(byCol))
	for id := range byCol {
		colIDs = append(colIDs, id)
	}
	sort.Strings(colIDs)

	out := make([]domain.CollectionSummary, 0, len(colIDs))
	for _, cid := range colIDs {
		reqs := byCol[cid]
		sortRequestSummaries(reqs)
		var envList []string
		for e := range colEnvs[cid] {
			envList = append(envList, e)
		}
		sort.Strings(envList)
		out = append(out, domain.CollectionSummary{
			ID:           cid,
			Name:         cid,
			RequiredEnvs: envList,
			Requests:     reqs,
		})
	}
	return out, nil
}

func (s *LocalStore) GetRequestSummary(ctx context.Context, workspaceID, collectionID, requestID string) (*domain.RequestSummary, error) {
	rd, err := s.GetCollectionRequest(ctx, workspaceID, collectionID, requestID)
	if err != nil {
		return nil, err
	}
	rs := buildRequestSummaryFromData(collectionID, requestID, *rd)
	return &rs, nil
}

func (s *LocalStore) GetCollectionRequest(_ context.Context, workspaceID, collectionID, requestID string) (*domain.RequestData, error) {
	if err := s.checkWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	col, err := s.loadCollections()
	if err != nil {
		return nil, err
	}
	candidates := candidateCollectionKeys(collectionID, requestID)
	for _, key := range candidates {
		if rd, ok := col.Requests[key]; ok {
			cp := rd
			return &cp, nil
		}
	}
	for existingKey, rd := range col.Requests {
		for _, key := range candidates {
			if strings.EqualFold(existingKey, key) {
				cp := rd
				return &cp, nil
			}
		}
	}
	return nil, domain.ErrNotFound
}

func (s *LocalStore) ListConnections(_ context.Context, workspaceID string) ([]domain.ConnectionSummary, error) {
	if err := s.checkWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	cf, err := s.loadConnections()
	if err != nil {
		return nil, err
	}
	out := make([]domain.ConnectionSummary, 0, len(cf.Connections))
	for _, cp := range cf.Connections {
		out = append(out, buildConnectionSummaryFromProfile(cp))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *LocalStore) GetConnection(_ context.Context, workspaceID, name string) (*domain.ConnectionProfile, error) {
	if err := s.checkWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	cf, err := s.loadConnections()
	if err != nil {
		return nil, err
	}
	for k, prof := range cf.Connections {
		if strings.EqualFold(k, name) || strings.EqualFold(prof.Name, name) {
			cp := prof
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *LocalStore) AppendAudit(context.Context, domain.AuditEvent) error { return nil }
func (s *LocalStore) ListAudit(context.Context, string, int) ([]domain.AuditEvent, error) {
	return []domain.AuditEvent{}, nil
}

// SplitCollectionRequestName splits a flat .httli/collections.json request key
// ("auth/login" -> "auth", "login"; "ping" -> "default", "ping").
func SplitCollectionRequestName(fullName string) (collectionID, requestID string) {
	trimmed := strings.TrimSpace(fullName)
	if idx := strings.Index(trimmed, "/"); idx > 0 {
		return trimmed[:idx], trimmed[idx+1:]
	}
	return "default", trimmed
}

func candidateCollectionKeys(collectionID, requestID string) []string {
	c := strings.ToLower(strings.TrimSpace(collectionID))
	r := strings.ToLower(strings.TrimSpace(requestID))
	var out []string
	if c != "" && c != "default" {
		out = append(out, c+"/"+r)
	}
	if r != "" {
		out = append(out, r)
	}
	if c == "default" {
		out = append(out, c+"/"+r)
	}
	return out
}

func extractPlaceholders(s string, dst map[string]struct{}) {
	if s == "" || !strings.Contains(s, "{{") {
		return
	}
	for _, m := range varPlaceholderRe.FindAllStringSubmatch(s, -1) {
		if len(m) > 1 {
			dst[m[1]] = struct{}{}
		}
	}
}

func buildRequestSummaryFromData(collectionID, requestID string, rd domain.RequestData) domain.RequestSummary {
	headers := make([]string, 0, len(rd.Headers))
	for k := range rd.Headers {
		headers = append(headers, k)
	}
	sort.Strings(headers)
	envSet := make(map[string]struct{})
	extractPlaceholders(rd.URL, envSet)
	extractPlaceholders(rd.Body, envSet)
	extractPlaceholders(rd.BearerToken, envSet)
	extractPlaceholders(rd.BasicAuth, envSet)
	for _, v := range rd.Headers {
		extractPlaceholders(v, envSet)
	}
	var envs []string
	for k := range envSet {
		envs = append(envs, k)
	}
	sort.Strings(envs)
	method := strings.ToUpper(strings.TrimSpace(rd.Method))
	if method == "" {
		method = "GET"
	}
	var orderCopy *int
	if rd.Order != nil {
		v := *rd.Order
		orderCopy = &v
	}
	return domain.RequestSummary{
		CollectionID: collectionID,
		RequestID:    requestID,
		Method:       method,
		URLTemplate:  collections.SanitizeTemplateURLForSummary(rd.URL),
		Description:  rd.Description,
		HeaderNames:  headers,
		RequiredEnvs: envs,
		Connection:   rd.Connection,
		Order:        orderCopy,
	}
}

func buildConnectionSummaryFromProfile(cp domain.ConnectionProfile) domain.ConnectionSummary {
	authType := "none"
	if cp.Auth != nil && strings.TrimSpace(cp.Auth.Type) != "" {
		authType = strings.TrimSpace(cp.Auth.Type)
	}
	origin, err := conn.CanonicalOriginString(cp.BaseURL)
	if err != nil {
		origin = config.SanitizeURL(cp.BaseURL)
	}
	return domain.ConnectionSummary{
		Name:       cp.Name,
		BaseURL:    config.SanitizeURL(cp.BaseURL),
		Origin:     origin,
		AuthType:   authType,
		DefaultEnv: cp.DefaultEnv,
	}
}

func sortRequestSummaries(reqs []domain.RequestSummary) {
	sort.Slice(reqs, func(i, j int) bool {
		if (reqs[i].Order != nil) != (reqs[j].Order != nil) {
			return reqs[i].Order != nil
		}
		if reqs[i].Order != nil && *reqs[i].Order != *reqs[j].Order {
			return *reqs[i].Order < *reqs[j].Order
		}
		return reqs[i].RequestID < reqs[j].RequestID
	})
}

func parseCollectionStorageBytes(data []byte) (domain.CollectionStorage, error) {
	return decodeDomainCollectionStorage(data)
}

func decodeDomainCollectionStorage(data []byte) (domain.CollectionStorage, error) {
	return collections.DecodeDomainStorage(data)
}

var _ = time.Second
