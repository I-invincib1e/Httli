// Package exporter converts secret-free Httli collections and connections into
// Httli JSON, Postman Collection v2.1, OpenAPI 3.0.3 (YAML/JSON), and cURL formats.
package exporter

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/workspace"
)

// Format identifies a supported collection export output format.
type Format string

const (
	FormatHttli       Format = "httli"
	FormatPostman     Format = "postman"
	FormatOpenAPIYAML Format = "openapi-yaml"
	FormatOpenAPIJSON Format = "openapi-json"
	FormatCurl        Format = "curl"
)

// Options configures collection export behavior.
type Options struct {
	Format    Format
	Name      string
	Prefix    string
	Workspace *workspace.Workspace
}

// ExportItem pairs a normalized saved request with its resolved connection metadata.
type ExportItem struct {
	Name        string
	Data        domain.RequestData
	ResolvedURL string
	BaseOrigin  string
	PathSuffix  string
	Connection  *domain.ConnectionProfile
}

// ParseFormat normalizes rawFormat (and falls back to outputPath extension heuristics where explicit).
func ParseFormat(rawFormat, outputPath string) (Format, error) {
	f := strings.ToLower(strings.TrimSpace(rawFormat))
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(outputPath)))

	switch f {
	case "", "httli", "json":
		return FormatHttli, nil
	case "postman", "postman-v2.1", "v2.1":
		return FormatPostman, nil
	case "openapi":
		if ext == ".json" {
			return FormatOpenAPIJSON, nil
		}
		return FormatOpenAPIYAML, nil
	case "openapi-yaml", "yaml", "yml":
		return FormatOpenAPIYAML, nil
	case "openapi-json":
		return FormatOpenAPIJSON, nil
	case "curl", "sh":
		return FormatCurl, nil
	default:
		return "", fmt.Errorf("%w: unsupported export format %q (expected httli, postman, openapi, openapi-yaml, openapi-json, or curl)", domain.ErrValidation, rawFormat)
	}
}

// ExportWorkspace loads collections and connections from opts.Workspace (or resolved default)
// and serializes them into opts.Format without ever exporting literal secrets.
func ExportWorkspace(opts Options) ([]byte, error) {
	ws := opts.Workspace
	if ws == nil {
		var err error
		ws, err = storage.ResolveWorkspace()
		if err != nil {
			return nil, err
		}
	}
	colStorage, err := collections.LoadAllInWorkspace(ws)
	if err != nil {
		return nil, err
	}
	conns, err := conn.LoadConnectionsFile(ws.ConnectionsPath())
	if err != nil {
		if os.IsNotExist(err) {
			conns = &domain.ConnectionsFile{Connections: make(map[string]domain.ConnectionProfile)}
		} else {
			return nil, err
		}
	}
	return ExportData(colStorage, conns, opts)
}

// ExportData validates, orders, and converts storage + conns into the requested export format.
func ExportData(colStorage domain.CollectionStorage, conns *domain.ConnectionsFile, opts Options) ([]byte, error) {
	format := opts.Format
	if format == "" {
		format = FormatHttli
	}
	title := strings.TrimSpace(opts.Name)
	if title == "" {
		title = "Httli Collection"
	}

	items, filteredStorage, err := PrepareExport(colStorage, conns, opts.Prefix)
	if err != nil {
		return nil, err
	}

	switch format {
	case FormatHttli:
		raw, err := json.MarshalIndent(filteredStorage, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(raw, '\n'), nil
	case FormatPostman:
		return exportPostman(title, items)
	case FormatOpenAPIYAML:
		return exportOpenAPI(title, items, false)
	case FormatOpenAPIJSON:
		return exportOpenAPI(title, items, true)
	case FormatCurl:
		return exportCurl(title, items)
	default:
		return nil, fmt.Errorf("%w: unsupported export format %q", domain.ErrValidation, format)
	}
}

// PrepareExport validates secret hygiene, filters by prefix, orders requests, and enriches URLs
// cleanly from connection profiles while keeping {{VAR}} placeholders intact.
func PrepareExport(colStorage domain.CollectionStorage, conns *domain.ConnectionsFile, prefix string) ([]ExportItem, domain.CollectionStorage, error) {
	filtered := domain.CollectionStorage{Requests: make(map[string]domain.RequestData)}
	prefix = strings.ToLower(strings.TrimSpace(prefix))

	var targets []string
	for name, rd := range colStorage.Requests {
		if prefix != "" && !strings.HasPrefix(strings.ToLower(name), prefix) {
			continue
		}
		if err := collections.ValidateNoLiteralSecrets(rd); err != nil {
			return nil, filtered, fmt.Errorf("collection %q contains literal credentials and cannot be exported: %w", name, err)
		}
		filtered.Requests[name] = rd
		targets = append(targets, name)
	}

	sort.Strings(targets)
	if ordered, err := collections.ResolveExecutionOrderForStorage(filtered, targets); err == nil {
		targets = ordered
	}

	resolver := conn.NewConnectionResolver(conns)
	items := make([]ExportItem, 0, len(targets))
	for _, name := range targets {
		rd := cloneExportRequestData(filtered.Requests[name])
		item := buildExportItem(name, rd, resolver)
		items = append(items, item)
	}
	return items, filtered, nil
}

func buildExportItem(name string, rd domain.RequestData, resolver *conn.ConnectionResolver) ExportItem {
	var prof *domain.ConnectionProfile
	rawTarget := strings.TrimSpace(rd.URL)
	if len(rd.Query) > 0 {
		if withQuery, err := config.AppendQueryParams(rawTarget, rd.Query, true); err == nil {
			rawTarget = withQuery
		}
	}

	if resolver != nil {
		if cname, rel, isAt, err := conn.ParseConnTarget(rawTarget); err == nil && isAt {
			if p, ok := resolver.Get(cname); ok {
				cp := p
				prof = &cp
				if strings.TrimSpace(p.BaseURL) != "" {
					rawTarget = joinTemplatedBaseAndRel(p.BaseURL, rel)
				}
			}
		} else if strings.TrimSpace(rd.Connection) != "" {
			if p, ok := resolver.Get(strings.TrimSpace(rd.Connection)); ok {
				cp := p
				prof = &cp
				if strings.HasPrefix(rawTarget, "/") && strings.TrimSpace(p.BaseURL) != "" {
					rawTarget = joinTemplatedBaseAndRel(p.BaseURL, rawTarget)
				}
			}
		} else if origin, err := conn.CanonicalOriginString(rawTarget); err == nil && origin != "" {
			for _, sum := range resolver.Summaries() {
				if p, ok := resolver.Get(sum.Name); ok {
					if po, perr := conn.CanonicalOriginString(p.BaseURL); perr == nil && po == origin {
						cp := p
						prof = &cp
						break
					}
				}
			}
		}
	}

	if prof != nil {
		mergeSafeConnectionDefaults(&rd, *prof)
	}

	baseOrigin, pathSuffix := splitOriginAndSuffix(rawTarget)
	return ExportItem{
		Name:        name,
		Data:        rd,
		ResolvedURL: rawTarget,
		BaseOrigin:  baseOrigin,
		PathSuffix:  pathSuffix,
		Connection:  prof,
	}
}

func mergeSafeConnectionDefaults(rd *domain.RequestData, prof domain.ConnectionProfile) {
	if len(prof.Headers) > 0 {
		if rd.Headers == nil {
			rd.Headers = make(map[string]string, len(prof.Headers))
		}
		for hk, hv := range prof.Headers {
			if config.IsSensitiveHeader(hk) && !config.IsPlaceholderOnly(hv) {
				continue
			}
			if !hasExportHeaderCI(rd.Headers, hk) {
				rd.Headers[hk] = hv
			}
		}
	}
	if prof.Auth == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(prof.Auth.Type)) {
	case "bearer":
		if strings.TrimSpace(rd.BearerToken) == "" && !hasExportHeaderCI(rd.Headers, "Authorization") {
			ref := strings.TrimSpace(prof.Auth.TokenRef)
			if ref == "" {
				ref = "API_TOKEN"
			}
			rd.BearerToken = "{{" + ref + "}}"
		}
	case "basic":
		if strings.TrimSpace(rd.BasicAuth) == "" && !hasExportHeaderCI(rd.Headers, "Authorization") {
			ref := strings.TrimSpace(prof.Auth.BasicRef)
			if ref != "" {
				rd.BasicAuth = "{{" + ref + "}}"
			}
		}
	case "api_key":
		hdr := strings.TrimSpace(prof.Auth.HeaderName)
		if hdr == "" {
			hdr = "X-API-Key"
		}
		ref := strings.TrimSpace(prof.Auth.TokenRef)
		if ref == "" {
			ref = "API_KEY"
		}
		if !hasExportHeaderCI(rd.Headers, hdr) {
			if rd.Headers == nil {
				rd.Headers = make(map[string]string)
			}
			rd.Headers[hdr] = "{{" + ref + "}}"
		}
	}
}

func joinTemplatedBaseAndRel(base, rel string) string {
	b := strings.TrimRight(strings.TrimSpace(base), "/")
	r := strings.TrimSpace(rel)
	if r == "" {
		return b
	}
	if strings.HasPrefix(r, "/") || strings.HasPrefix(r, "?") || strings.HasPrefix(r, "#") {
		return b + r
	}
	return b + "/" + r
}

func splitOriginAndSuffix(rawURL string) (origin, suffix string) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", "/"
	}
	if originStr, err := conn.CanonicalOriginString(trimmed); err == nil && originStr != "" {
		schemeEnd := strings.Index(trimmed, "://")
		if schemeEnd >= 0 {
			rest := trimmed[schemeEnd+3:]
			if slash := strings.IndexAny(rest, "/?#"); slash >= 0 {
				suf := rest[slash:]
				if strings.HasPrefix(suf, "?") || strings.HasPrefix(suf, "#") {
					suf = "/" + suf
				}
				return originStr, suf
			}
			return originStr, "/"
		}
	}

	// Templated origin such as {{BASE_URL}}/v1/users?x=1
	if strings.HasPrefix(trimmed, "{{") {
		if closeIdx := strings.Index(trimmed, "}}"); closeIdx >= 0 {
			baseVar := trimmed[:closeIdx+2]
			rest := trimmed[closeIdx+2:]
			if rest == "" {
				return baseVar, "/"
			}
			if strings.HasPrefix(rest, "?") || strings.HasPrefix(rest, "#") {
				return baseVar, "/" + rest
			}
			if !strings.HasPrefix(rest, "/") {
				rest = "/" + rest
			}
			return baseVar, rest
		}
	}

	if strings.HasPrefix(trimmed, "/") {
		return "", trimmed
	}
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" && u.Host != "" {
		pathPart := u.EscapedPath()
		if pathPart == "" {
			pathPart = "/"
		}
		if u.RawQuery != "" {
			pathPart += "?" + u.RawQuery
		}
		return u.Scheme + "://" + u.Host, pathPart
	}
	return "", "/" + strings.TrimLeft(trimmed, "/")
}

func cloneExportRequestData(rd domain.RequestData) domain.RequestData {
	cp := rd
	if rd.Headers != nil {
		cp.Headers = make(map[string]string, len(rd.Headers))
		for k, v := range rd.Headers {
			cp.Headers[k] = v
		}
	}
	cp.Assert = append([]string(nil), rd.Assert...)
	cp.Capture = append([]string(nil), rd.Capture...)
	return cp
}

func hasExportHeaderCI(headers map[string]string, key string) bool {
	for k := range headers {
		if strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(key)) {
			return true
		}
	}
	return false
}
