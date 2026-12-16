package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// IsPlaceholderOnly returns true if s contains at least one {{VAR}} placeholder
// and no literal non-whitespace characters outside placeholders.
func IsPlaceholderOnly(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || !interpolateRe.MatchString(trimmed) {
		return false
	}
	remainder := interpolateRe.ReplaceAllString(trimmed, "")
	return strings.TrimSpace(remainder) == ""
}

// IsSensitiveHeader reports whether a header name typically carries credentials or session tokens.
func IsSensitiveHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"x-api-key", "api-key", "apikey",
		"x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token",
		"x-amz-security-token", "x-session-token":
		return true
	}
	for _, kw := range []string{
		"secret", "password", "passwd", "api-key", "apikey",
		"auth-token", "access-token", "refresh-token", "session-token",
		"private-key", "credential", "bearer",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// IsSensitiveParam reports whether a URL query parameter name typically holds a secret.
func IsSensitiveParam(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "token", "access_token", "refresh_token", "id_token",
		"api_key", "apikey", "key", "secret", "client_secret",
		"password", "passwd", "pass", "auth", "authorization",
		"sig", "signature", "x-amz-security-token", "x-amz-credential":
		return true
	}
	return false
}

// IsSensitiveJSONKey reports whether a JSON object key typically holds a secret credential.
func IsSensitiveJSONKey(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "password", "passwd", "pass", "secret", "client_secret",
		"api_key", "apikey", "access_token", "refresh_token", "id_token",
		"private_key", "token", "auth_token", "bearer_token",
		"authorization", "basic_auth":
		return true
	}
	return false
}

type urlParts struct {
	scheme    string
	userinfo  string
	host      string
	path      string
	rawQuery  string
	fragment  string
	hasScheme bool
}

func splitURLParts(rawURL string) urlParts {
	var p urlParts
	rest := rawURL
	if idx := strings.Index(rest, "://"); idx != -1 {
		p.scheme = rest[:idx+3]
		p.hasScheme = true
		rest = rest[idx+3:]
	}
	if fragIdx := strings.Index(rest, "#"); fragIdx != -1 {
		p.fragment = rest[fragIdx:]
		rest = rest[:fragIdx]
	}
	if qIdx := strings.Index(rest, "?"); qIdx != -1 {
		p.rawQuery = rest[qIdx+1:]
		rest = rest[:qIdx]
	}
	authority := rest
	if slashIdx := strings.Index(rest, "/"); slashIdx != -1 {
		authority = rest[:slashIdx]
		p.path = rest[slashIdx:]
	}
	if p.hasScheme {
		if atIdx := strings.LastIndex(authority, "@"); atIdx != -1 {
			p.userinfo = authority[:atIdx]
			p.host = authority[atIdx+1:]
		} else {
			p.host = authority
		}
	} else {
		p.path = authority + p.path
	}
	return p
}

func (p urlParts) rebuild() string {
	var b strings.Builder
	b.WriteString(p.scheme)
	if p.userinfo != "" {
		b.WriteString(p.userinfo)
		b.WriteByte('@')
	}
	b.WriteString(p.host)
	b.WriteString(p.path)
	if p.rawQuery != "" {
		b.WriteByte('?')
		b.WriteString(p.rawQuery)
	}
	b.WriteString(p.fragment)
	return b.String()
}

// SanitizeURL removes URL userinfo credentials and redacts sensitive query parameter values.
func SanitizeURL(rawURL string) string {
	if strings.TrimSpace(rawURL) == "" {
		return rawURL
	}
	p := splitURLParts(rawURL)
	changed := false
	if p.userinfo != "" {
		p.userinfo = ""
		changed = true
	}
	if p.rawQuery != "" {
		pairs := strings.Split(p.rawQuery, "&")
		for i, pair := range pairs {
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) != 2 || kv[1] == "" {
				continue
			}
			key := kv[0]
			if dec, err := url.QueryUnescape(key); err == nil {
				key = dec
			}
			if !IsSensitiveParam(key) {
				continue
			}
			val := kv[1]
			if dec, err := url.QueryUnescape(val); err == nil {
				val = dec
			}
			if !IsPlaceholderOnly(val) {
				pairs[i] = kv[0] + "=REDACTED"
				changed = true
			}
		}
		if changed {
			p.rawQuery = strings.Join(pairs, "&")
		}
	}
	if !changed {
		return rawURL
	}
	return p.rebuild()
}

// ValidateNoLiteralURLSecrets ensures a URL does not embed literal userinfo or sensitive query parameters.
func ValidateNoLiteralURLSecrets(rawURL string) error {
	p := splitURLParts(rawURL)
	if p.userinfo != "" && !IsPlaceholderOnly(p.userinfo) {
		parts := strings.SplitN(p.userinfo, ":", 2)
		for _, part := range parts {
			if strings.TrimSpace(part) != "" && !IsPlaceholderOnly(part) {
				return fmt.Errorf("refusing to store literal URL userinfo credentials in collection; use {{VAR}} placeholders instead")
			}
		}
	}
	if p.rawQuery != "" {
		for _, pair := range strings.Split(p.rawQuery, "&") {
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) != 2 || strings.TrimSpace(kv[1]) == "" {
				continue
			}
			key := kv[0]
			if dec, err := url.QueryUnescape(key); err == nil {
				key = dec
			}
			if !IsSensitiveParam(key) {
				continue
			}
			val := kv[1]
			if dec, err := url.QueryUnescape(val); err == nil {
				val = dec
			}
			if !IsPlaceholderOnly(val) {
				return fmt.Errorf("refusing to store literal credential in URL query parameter %q; use a {{VAR}} placeholder instead", key)
			}
		}
	}
	return nil
}

// ValidateNoLiteralJSONSecrets checks JSON bodies for credential fields containing literal values.
func ValidateNoLiteralJSONSecrets(body string) error {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (!strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[")) {
		return nil
	}
	var root interface{}
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		return nil
	}
	return walkJSONSecrets(root)
}

func walkJSONSecrets(node interface{}) error {
	switch v := node.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := v[k]
			if IsSensitiveJSONKey(k) {
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" && !IsPlaceholderOnly(s) {
					return fmt.Errorf("refusing to store literal credential in JSON body field %q; use a {{VAR}} placeholder instead", k)
				}
			}
			if err := walkJSONSecrets(val); err != nil {
				return err
			}
		}
	case []interface{}:
		for _, item := range v {
			if err := walkJSONSecrets(item); err != nil {
				return err
			}
		}
	}
	return nil
}
