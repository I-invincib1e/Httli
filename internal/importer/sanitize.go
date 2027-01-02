// Package importer converts Postman Collection v2.1 and OpenAPI 3.0/3.1 specifications
// into secret-free Httli collection requests and connection profiles.
package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/workspace"
)

var (
	anyBracedPlaceholderRe = regexp.MustCompile(`\{\{\s*([^{}]+?)\s*\}\}`)
	validPlaceholderRe     = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	extractPlaceholderRe   = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_]+)\s*\}\}`)
)

// ImportedVariable captures an extracted collection, environment, or server variable.
type ImportedVariable struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	IsSecret bool   `json:"is_secret"`
	Source   string `json:"source,omitempty"`
}

// ImportResult holds the secret-free imported collections, inferred connections,
// extracted variables, and required {{VAR}} placeholders.
type ImportResult struct {
	Collection   domain.CollectionStorage `json:"collection"`
	Connections  domain.ConnectionsFile   `json:"connections"`
	Variables    []ImportedVariable       `json:"variables,omitempty"`
	Placeholders []string                 `json:"placeholders,omitempty"`
	Warnings     []string                 `json:"warnings,omitempty"`
}

// ValidateNoLiteralSecrets verifies that rd complies with internal/collections.ValidateNoLiteralSecrets rules.
func ValidateNoLiteralSecrets(rd domain.RequestData) error {
	return collections.ValidateNoLiteralSecrets(toCollectionsRequestData(rd))
}

// ValidateCollection verifies that every request in col is properly named and contains no literal secrets.
func ValidateCollection(col domain.CollectionStorage) error {
	names := make([]string, 0, len(col.Requests))
	for name := range col.Requests {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" || strings.Contains(trimmed, "//") || strings.HasPrefix(trimmed, "/") || strings.HasSuffix(trimmed, "/") {
			return fmt.Errorf("invalid imported request name %q", name)
		}
		if err := ValidateNoLiteralSecrets(col.Requests[name]); err != nil {
			return fmt.Errorf("request %q: %w", name, err)
		}
	}
	return nil
}

func toCollectionsRequestData(rd domain.RequestData) collections.RequestData {
	return collections.RequestData{
		Method:          rd.Method,
		URL:             rd.URL,
		Query:           append([]string(nil), rd.Query...),
		Headers:         rd.Headers,
		Body:            rd.Body,
		BearerToken:     rd.BearerToken,
		BasicAuth:       rd.BasicAuth,
		TimeoutStr:      rd.TimeoutStr,
		FollowRedirects: rd.FollowRedirects,
		Insecure:        rd.Insecure,
		CACert:          rd.CACert,
		Retry:           rd.Retry,
		RetryDelay:      rd.RetryDelay,
		RetryBackoff:    rd.RetryBackoff,
		Stream:          rd.Stream,
		Extract:         rd.Extract,
		IdleTimeoutStr:  rd.IdleTimeoutStr,
		Usage:           rd.Usage,
		Assert:          rd.Assert,
		Capture:         rd.Capture,
		Order:           rd.Order,
		Description:     rd.Description,
		CreatedAt:       rd.CreatedAt,
		UpdatedAt:       rd.UpdatedAt,
	}
}

// SanitizeRequestData converts literal credentials across bearer auth, basic auth,
// sensitive headers, URL userinfo/query params, and JSON/form bodies into {{VAR_NAME}}
// placeholders, then validates ValidateNoLiteralSecrets.
func SanitizeRequestData(rd *domain.RequestData, extraSecretHeaders ...string) ([]string, error) {
	if rd == nil {
		return nil, errors.New("request data is nil")
	}

	rd.URL = normalizeBracedPlaceholders(rd.URL)
	rd.Body = normalizeBracedPlaceholders(rd.Body)
	rd.BearerToken = normalizeBracedPlaceholders(rd.BearerToken)
	rd.BasicAuth = normalizeBracedPlaceholders(rd.BasicAuth)
	for k, v := range rd.Headers {
		rd.Headers[k] = normalizeBracedPlaceholders(v)
	}

	if strings.TrimSpace(rd.BearerToken) != "" && !config.IsPlaceholderOnly(rd.BearerToken) {
		rd.BearerToken = "{{API_TOKEN}}"
	}

	if strings.TrimSpace(rd.BasicAuth) != "" && !config.IsPlaceholderOnly(rd.BasicAuth) {
		parts := strings.SplitN(rd.BasicAuth, ":", 2)
		userPart := "{{API_USER}}"
		passPart := "{{API_PASS}}"
		if len(parts) == 2 {
			if config.IsPlaceholderOnly(parts[0]) {
				userPart = parts[0]
			}
			if strings.TrimSpace(parts[1]) == "" {
				passPart = ""
			} else if config.IsPlaceholderOnly(parts[1]) {
				passPart = parts[1]
			}
			rd.BasicAuth = userPart + ":" + passPart
		} else {
			rd.BasicAuth = "{{API_USER}}:{{API_PASS}}"
		}
	}

	extraSecretSet := make(map[string]bool, len(extraSecretHeaders))
	for _, h := range extraSecretHeaders {
		if trimmed := strings.ToLower(strings.TrimSpace(h)); trimmed != "" {
			extraSecretSet[trimmed] = true
		}
	}

	sanitizeHeadersMap(rd.Headers, extraSecretSet)
	rd.URL = sanitizeURLSecrets(rd.URL, nil)
	rd.Body = sanitizeBodySecrets(rd.Body, rd.Headers)

	if err := ValidateNoLiteralSecrets(*rd); err != nil {
		return nil, err
	}
	return CollectPlaceholders(*rd), nil
}

// SanitizeConnectionProfile ensures a ConnectionProfile contains no literal secrets in URLs or headers.
func SanitizeConnectionProfile(cp *domain.ConnectionProfile) {
	if cp == nil {
		return
	}
	cp.BaseURL = sanitizeURLSecrets(normalizeBracedPlaceholders(cp.BaseURL), nil)
	if cp.ProxyURL != "" {
		cp.ProxyURL = sanitizeURLSecrets(normalizeBracedPlaceholders(cp.ProxyURL), nil)
	}
	for k, v := range cp.Headers {
		cp.Headers[k] = normalizeBracedPlaceholders(v)
	}
	sanitizeHeadersMap(cp.Headers, nil)
	if cp.Auth != nil && cp.Auth.TokenURL != "" {
		cp.Auth.TokenURL = sanitizeURLSecrets(normalizeBracedPlaceholders(cp.Auth.TokenURL), nil)
	}
}

func sanitizeHeadersMap(headers map[string]string, extraSecretSet map[string]bool) {
	for k, v := range headers {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || config.IsPlaceholderOnly(trimmed) {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if !redact.IsSensitiveHeader(k) && !extraSecretSet[lk] {
			continue
		}
		switch lk {
		case "authorization", "proxy-authorization":
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && isSupportedAuthScheme(fields[0]) {
				rest := strings.Join(fields[1:], " ")
				if !config.IsPlaceholderOnly(rest) {
					varName := "API_TOKEN"
					if strings.EqualFold(fields[0], "basic") {
						varName = "BASIC_AUTH"
					}
					headers[k] = fields[0] + " {{" + varName + "}}"
				}
			} else {
				headers[k] = "{{API_TOKEN}}"
			}
		case "cookie", "cookie2", "set-cookie":
			headers[k] = sanitizeCookieHeader(v, lk == "set-cookie")
		default:
			headers[k] = "{{" + toEnvVarName(k) + "}}"
		}
	}
}

func isSupportedAuthScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "bearer", "basic", "token", "apikey", "digest":
		return true
	default:
		return false
	}
}

func sanitizeCookieHeader(v string, isSetCookie bool) string {
	parts := strings.Split(v, ";")
	for idx, part := range parts {
		if isSetCookie && idx > 0 {
			break
		}
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		prefix := ""
		if idx > 0 {
			prefix = " "
		}
		if ck, cv, ok := strings.Cut(trimmed, "="); ok {
			ck = strings.TrimSpace(ck)
			cv = strings.TrimSpace(cv)
			if cv != "" && !config.IsPlaceholderOnly(cv) {
				varName := "COOKIE_" + toEnvVarName(ck)
				parts[idx] = prefix + ck + "={{" + varName + "}}"
			}
		} else if !config.IsPlaceholderOnly(trimmed) {
			parts[idx] = prefix + "{{SESSION_COOKIE}}"
		}
	}
	return strings.Join(parts, ";")
}

func sanitizeURLSecrets(rawURL string, extraSecretParams map[string]bool) string {
	if strings.TrimSpace(rawURL) == "" {
		return rawURL
	}
	if parsed, err := url.Parse(rawURL); err == nil && parsed.User != nil {
		uName := parsed.User.Username()
		_, hasPass := parsed.User.Password()
		changed := false
		if uName != "" && !config.IsPlaceholderOnly(uName) {
			uName = "{{URL_USER}}"
			changed = true
		}
		if hasPass {
			rawURL = replaceRawUserinfo(rawURL, uName+":{{URL_PASS}}")
		} else if changed {
			rawURL = replaceRawUserinfo(rawURL, uName)
		}
	}

	if qIdx := strings.Index(rawURL, "?"); qIdx != -1 {
		prefix := rawURL[:qIdx+1]
		rawQ := rawURL[qIdx+1:]
		frag := ""
		if fIdx := strings.Index(rawQ, "#"); fIdx != -1 {
			frag = rawQ[fIdx:]
			rawQ = rawQ[:fIdx]
		}
		if sanitizedQ, changed := sanitizeQueryPairs(rawQ, extraSecretParams); changed {
			rawURL = prefix + sanitizedQ + frag
		}
	}
	return rawURL
}

func sanitizeQueryPairs(raw string, extraSecretParams map[string]bool) (string, bool) {
	if raw == "" {
		return raw, false
	}
	pairs := strings.Split(raw, "&")
	changed := false
	for idx, pair := range pairs {
		qk, qv, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(qv) == "" {
			continue
		}
		decKey := qk
		if u, err := url.QueryUnescape(qk); err == nil {
			decKey = u
		}
		decVal := qv
		if u, err := url.QueryUnescape(qv); err == nil {
			decVal = u
		}
		if strings.TrimSpace(decVal) == "" {
			continue
		}
		isExtra := extraSecretParams != nil && extraSecretParams[strings.ToLower(strings.TrimSpace(decKey))]
		if (isSensitiveImporterParam(decKey) || isExtra) && !config.IsPlaceholderOnly(decVal) {
			pairs[idx] = qk + "={{" + toEnvVarName(decKey) + "}}"
			changed = true
		}
	}
	return strings.Join(pairs, "&"), changed
}

func replaceRawUserinfo(rawURL, replacement string) string {
	schemeIdx := strings.Index(rawURL, "://")
	if schemeIdx == -1 {
		return rawURL
	}
	rest := rawURL[schemeIdx+3:]
	slashIdx := strings.IndexAny(rest, "/?#")
	authority := rest
	suffix := ""
	if slashIdx != -1 {
		authority = rest[:slashIdx]
		suffix = rest[slashIdx:]
	}
	atIdx := strings.LastIndex(authority, "@")
	if atIdx == -1 {
		return rawURL
	}
	return rawURL[:schemeIdx+3] + replacement + "@" + authority[atIdx+1:] + suffix
}

func sanitizeBodySecrets(body string, headers map[string]string) string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return body
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var root interface{}
		if err := json.Unmarshal([]byte(trimmed), &root); err == nil {
			if sanitizeJSONTree(root) {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(root); err == nil {
					return strings.TrimSpace(buf.String())
				}
			}
		}
		return body
	}
	if config.IsFormBody(body, headers) {
		if sanitized, changed := sanitizeQueryPairs(body, nil); changed {
			return sanitized
		}
	}
	return body
}

func sanitizeJSONTree(node interface{}) bool {
	changed := false
	switch n := node.(type) {
	case map[string]interface{}:
		for k, val := range n {
			if isSensitiveImporterJSONKey(k) {
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" && !config.IsPlaceholderOnly(s) {
					n[k] = "{{" + toEnvVarName(k) + "}}"
					changed = true
					continue
				}
			}
			if sanitizeJSONTree(val) {
				changed = true
			}
		}
	case []interface{}:
		for _, item := range n {
			if sanitizeJSONTree(item) {
				changed = true
			}
		}
	}
	return changed
}

func isSensitiveImporterJSONKey(k string) bool {
	if redact.IsSensitiveJSONKey(k) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(k))
	if lower == "token_type" || strings.HasSuffix(lower, "_tokens") || strings.HasSuffix(lower, "-tokens") {
		return false
	}
	for _, suffix := range []string{
		"_token", "-token",
		"_secret", "-secret",
		"_password", "-password",
		"_passwd", "-passwd",
		"_api_key", "-api-key", "_apikey", "-apikey",
		"_private_key", "-private-key",
		"_signing_key", "-signing-key",
		"_credential", "-credential",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	for _, prefix := range []string{"secret_", "secret-", "password_", "password-"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isSensitiveImporterHeader(k string) bool {
	return redact.IsSensitiveHeader(k)
}

func isSensitiveImporterParam(k string) bool {
	return redact.IsSensitiveParam(k) || isSensitiveImporterJSONKey(k)
}

func normalizeBracedPlaceholders(s string) string {
	if s == "" || !strings.Contains(s, "{{") {
		return s
	}
	return anyBracedPlaceholderRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := anyBracedPlaceholderRe.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		inner := strings.TrimSpace(sub[1])
		if inner == "" {
			return m
		}
		if validPlaceholderRe.MatchString(inner) {
			return "{{" + inner + "}}"
		}
		return "{{" + toEnvVarName(inner) + "}}"
	})
}

// CollectPlaceholders extracts all sorted unique {{VAR}} names referenced in rd.
func CollectPlaceholders(rd domain.RequestData) []string {
	seen := make(map[string]bool)
	scan := func(s string) {
		for _, m := range extractPlaceholderRe.FindAllStringSubmatch(s, -1) {
			if len(m) > 1 {
				seen[m[1]] = true
			}
		}
	}
	scan(rd.URL)
	scan(rd.Body)
	scan(rd.BearerToken)
	scan(rd.BasicAuth)
	for _, v := range rd.Headers {
		scan(v)
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func collectResultPlaceholders(res *ImportResult) []string {
	seen := make(map[string]bool)
	for _, rd := range res.Collection.Requests {
		for _, p := range CollectPlaceholders(rd) {
			seen[p] = true
		}
	}
	for _, cp := range res.Connections.Connections {
		for _, m := range extractPlaceholderRe.FindAllStringSubmatch(cp.BaseURL, -1) {
			if len(m) > 1 {
				seen[m[1]] = true
			}
		}
		for _, v := range cp.Headers {
			for _, m := range extractPlaceholderRe.FindAllStringSubmatch(v, -1) {
				if len(m) > 1 {
					seen[m[1]] = true
				}
			}
		}
		if cp.Auth != nil {
			for _, ref := range []string{cp.Auth.TokenRef, cp.Auth.BasicRef, cp.Auth.ClientIDRef, cp.Auth.ClientSecretRef} {
				if strings.TrimSpace(ref) != "" {
					seen[strings.TrimSpace(ref)] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// WriteToWorkspace validates and atomically writes imported collections.json and connections.json
// with strict 0600 permissions inside ws. mode can be "merge" (default), "overwrite", or "replace".
func WriteToWorkspace(ws *workspace.Workspace, res *ImportResult, mode string) error {
	if ws == nil {
		return errors.New("workspace is nil")
	}
	if res == nil {
		return errors.New("import result is nil")
	}
	if err := ValidateCollection(res.Collection); err != nil {
		return err
	}
	if err := ws.EnsureDirs(); err != nil {
		return err
	}

	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "" {
		normMode = "merge"
	}

	err := workspace.UpdateFileLocked(ws.CollectionsPath(), func(existing []byte) ([]byte, error) {
		col := domain.CollectionStorage{Requests: make(map[string]domain.RequestData)}
		if normMode != "replace" && len(bytes.TrimSpace(existing)) > 0 {
			if err := json.Unmarshal(existing, &col); err != nil {
				return nil, fmt.Errorf("parse existing collections.json: %w", err)
			}
			if col.Requests == nil {
				col.Requests = make(map[string]domain.RequestData)
			}
		}
		for name, rd := range res.Collection.Requests {
			if _, exists := col.Requests[name]; exists && normMode == "merge" {
				continue
			}
			col.Requests[name] = rd
		}
		data, err := json.MarshalIndent(col, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	})
	if err != nil {
		return err
	}

	if len(res.Connections.Connections) > 0 {
		err = workspace.UpdateFileLocked(ws.ConnectionsPath(), func(existing []byte) ([]byte, error) {
			conns := domain.ConnectionsFile{Connections: make(map[string]domain.ConnectionProfile)}
			if normMode != "replace" && len(bytes.TrimSpace(existing)) > 0 {
				if err := json.Unmarshal(existing, &conns); err != nil {
					return nil, fmt.Errorf("parse existing connections.json: %w", err)
				}
				if conns.Connections == nil {
					conns.Connections = make(map[string]domain.ConnectionProfile)
				}
			}
			for name, cp := range res.Connections.Connections {
				if _, exists := conns.Connections[name]; exists && normMode == "merge" {
					continue
				}
				conns.Connections[name] = cp
			}
			data, err := json.MarshalIndent(conns, "", "  ")
			if err != nil {
				return nil, err
			}
			return append(data, '\n'), nil
		})
		if err != nil {
			return err
		}
	}

	return nil
}

func toEnvVarName(s string) string {
	var b strings.Builder
	prevUnderscore := false
	var prevRune rune
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			// Insert underscore on camelCase boundary (lower -> upper).
			if b.Len() > 0 && unicode.IsUpper(r) && unicode.IsLower(prevRune) && !prevUnderscore {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToUpper(r))
			prevUnderscore = false
			prevRune = r
		} else if !prevUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			prevUnderscore = true
			prevRune = r
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "SECRET"
	}
	if res[0] >= '0' && res[0] <= '9' {
		res = "V_" + res
	}
	return res
}

func slugify(s string) string {
	var b strings.Builder
	prevDash := false
	var prevRune rune
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if b.Len() > 0 && unicode.IsUpper(r) && unicode.IsLower(prevRune) && !prevDash {
				b.WriteByte('-')
			}
			b.WriteRune(unicode.ToLower(r))
			prevDash = false
			prevRune = r
		} else if r == '_' {
			if b.Len() > 0 && !prevDash {
				b.WriteByte('_')
				prevDash = false
			}
			prevRune = r
		} else if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
			prevRune = r
		}
	}
	res := strings.Trim(b.String(), "-_")
	if res == "" {
		return "request"
	}
	return res
}

func joinNamespace(segments ...string) string {
	clean := make([]string, 0, len(segments))
	for _, seg := range segments {
		for _, part := range strings.Split(seg, "/") {
			if s := slugifySegment(part); s != "" {
				clean = append(clean, s)
			}
		}
	}
	if len(clean) == 0 {
		return "request"
	}
	return strings.Join(clean, "/")
}

func slugifySegment(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	var prevRune rune
	for _, r := range trimmed {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if b.Len() > 0 && unicode.IsUpper(r) && unicode.IsLower(prevRune) && !prevDash {
				b.WriteByte('-')
			}
			b.WriteRune(unicode.ToLower(r))
			prevDash = false
			prevRune = r
		} else if r == '_' {
			if b.Len() > 0 && !prevDash {
				b.WriteByte('_')
				prevDash = false
			}
			prevRune = r
		} else if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
			prevRune = r
		}
	}
	return strings.Trim(b.String(), "-_")
}

func uniqueRequestName(existing map[string]domain.RequestData, candidate string) string {
	if _, ok := existing[candidate]; !ok {
		return candidate
	}
	for i := 2; ; i++ {
		next := fmt.Sprintf("%s-%d", candidate, i)
		if _, ok := existing[next]; !ok {
			return next
		}
	}
}
