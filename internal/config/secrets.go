package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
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
	case "authorization", "proxy-authorization", "cookie", "cookie2", "set-cookie",
		"x-api-key", "api-key", "apikey", "x-apikey", "x-goog-api-key", "xi-api-key",
		"x-openai-api-key", "anthropic-api-key", "x-functions-key",
		"ocp-apim-subscription-key", "subscription-key",
		"x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token",
		"x-amz-security-token", "x-session-token", "x-vault-token",
		"private-token", "x-token", "token",
		"x-signature", "stripe-signature", "x-hub-signature", "x-hub-signature-256":
		return true
	}
	for _, suffix := range []string{"-token", "_token", "-secret", "_secret", "-api-key", "_api_key", "-apikey"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	for _, kw := range []string{
		"secret", "password", "passwd", "api-key", "apikey", "subscription-key",
		"auth-token", "access-token", "refresh-token", "session-token", "session-id",
		"private-key", "signing-key", "access-key", "master-key", "encryption-key",
		"credential", "bearer",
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
	case "token", "access_token", "access-token", "refresh_token", "id_token", "auth_token",
		"api_key", "apikey", "api-key", "x-api-key", "key", "secret", "client_secret",
		"app_key", "app_secret", "webhook_secret",
		"password", "passwd", "pass", "auth", "authorization", "bearer",
		"session", "session_id", "sid", "jwt", "private_key",
		"sig", "signature", "x-amz-signature", "x-amz-security-token", "x-amz-credential":
		return true
	}
	return false
}

// IsSensitiveJSONKey reports whether a JSON object key typically holds a secret credential.
func IsSensitiveJSONKey(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "password", "passwd", "pass", "secret", "secret_key", "secretkey", "client_secret", "clientsecret",
		"api_key", "apikey", "api-key", "x_api_key", "x-api-key", "access_token", "accesstoken",
		"refresh_token", "refreshtoken", "id_token", "idtoken",
		"private_key", "privatekey", "token", "auth_token", "authtoken", "bearer_token", "bearertoken",
		"session_token", "sessiontoken", "session_id", "sessionid",
		"jwt", "authorization", "basic_auth", "basicauth":
		return true
	}
	return false
}

// IsSensitiveEnvKey reports whether an environment variable name is likely to store a secret.
func IsSensitiveEnvKey(name string) bool {
	parts := strings.Split(strings.ToUpper(strings.TrimSpace(name)), "_")
	for _, part := range parts {
		switch part {
		case "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "PWD",
			"KEY", "APIKEY", "AUTH", "COOKIE", "CREDENTIAL", "CREDENTIALS",
			"BEARER", "JWT", "SIGNATURE", "PRIVATE":
			return true
		}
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
	return maskURL(rawURL, true, "REDACTED")
}

// MaskURLForDisplay masks URL userinfo credentials and sensitive query parameter values for terminal display.
func MaskURLForDisplay(rawURL string) string {
	return maskURL(rawURL, false, "***")
}

func maskURL(rawURL string, stripUserinfo bool, replacement string) string {
	if strings.TrimSpace(rawURL) == "" {
		return rawURL
	}
	p := splitURLParts(rawURL)
	changed := false
	if p.userinfo != "" {
		if stripUserinfo {
			p.userinfo = ""
			changed = true
		} else if !IsPlaceholderOnly(p.userinfo) {
			parts := strings.SplitN(p.userinfo, ":", 2)
			if len(parts) == 2 {
				u := parts[0]
				pw := parts[1]
				if strings.TrimSpace(u) != "" && !IsPlaceholderOnly(u) {
					u = replacement
				}
				if strings.TrimSpace(pw) != "" && !IsPlaceholderOnly(pw) {
					pw = replacement
				}
				masked := u + ":" + pw
				if masked != p.userinfo {
					p.userinfo = masked
					changed = true
				}
			} else if !IsPlaceholderOnly(p.userinfo) {
				p.userinfo = replacement
				changed = true
			}
		}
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
				pairs[i] = kv[0] + "=" + replacement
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

// MaskHeaderValue masks credential values in sensitive HTTP headers while preserving
// auth scheme prefixes, cookie names/attributes, and {{VAR}} placeholders.
func MaskHeaderValue(name, value string) string {
	if strings.TrimSpace(value) == "" || !IsSensitiveHeader(name) || IsPlaceholderOnly(value) {
		return value
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization":
		fields := strings.Fields(value)
		if len(fields) >= 2 {
			rest := strings.Join(fields[1:], " ")
			if IsPlaceholderOnly(rest) {
				return value
			}
			return fields[0] + " ***"
		}
		return "***"
	case "cookie", "cookie2":
		return maskCookiePairs(value, false)
	case "set-cookie":
		return maskCookiePairs(value, true)
	default:
		return "***"
	}
}

func maskCookiePairs(value string, setCookie bool) string {
	parts := strings.Split(value, ";")
	for i, part := range parts {
		if setCookie && i > 0 {
			// Subsequent segments on Set-Cookie are attributes (Path, HttpOnly, SameSite, etc.)
			break
		}
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		leadSpace := part[:len(part)-len(strings.TrimLeft(part, " \t"))]
		kv := strings.SplitN(trimmed, "=", 2)
		if len(kv) != 2 {
			if !IsPlaceholderOnly(trimmed) {
				parts[i] = leadSpace + "***"
			}
			continue
		}
		val := strings.TrimSpace(kv[1])
		if val != "" && !IsPlaceholderOnly(val) {
			parts[i] = leadSpace + strings.TrimSpace(kv[0]) + "=***"
		}
	}
	return strings.Join(parts, ";")
}

var (
	inlineAuthSchemeRe = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+([^\s"'` + "`" + `,;]+)`)
	inlineJSONKVRe     = regexp.MustCompile(`"([A-Za-z0-9_-]+)"\s*:\s*"([^"]*)"`)
	inlineFormKVRe     = regexp.MustCompile(`\b([A-Za-z0-9_.-]+)=([^\s&"'` + "`" + `;]+)`)
)

// MaskBodyForDisplay masks sensitive values in JSON, form-urlencoded, or plain-text request bodies for terminal display.
func MaskBodyForDisplay(body string, headers map[string]string) string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return body
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		masked := MaskJSONBody(body)
		if masked != body {
			return masked
		}
		return maskInlineSecrets(body)
	}
	if configIsForm := IsFormBody(body, headers); configIsForm {
		return maskFormBody(body)
	}
	return maskInlineSecrets(body)
}

func maskInlineSecrets(body string) string {
	masked := inlineAuthSchemeRe.ReplaceAllStringFunc(body, func(m string) string {
		parts := inlineAuthSchemeRe.FindStringSubmatch(m)
		if len(parts) != 3 || IsPlaceholderOnly(parts[2]) {
			return m
		}
		return parts[1] + " ***"
	})
	masked = inlineJSONKVRe.ReplaceAllStringFunc(masked, func(m string) string {
		parts := inlineJSONKVRe.FindStringSubmatch(m)
		if len(parts) != 3 || !IsSensitiveJSONKey(parts[1]) || strings.TrimSpace(parts[2]) == "" || IsPlaceholderOnly(parts[2]) {
			return m
		}
		return strings.Replace(m, `"`+parts[2]+`"`, `"***"`, 1)
	})
	masked = inlineFormKVRe.ReplaceAllStringFunc(masked, func(m string) string {
		parts := inlineFormKVRe.FindStringSubmatch(m)
		if len(parts) != 3 || !IsSensitiveParam(parts[1]) || strings.TrimSpace(parts[2]) == "" || IsPlaceholderOnly(parts[2]) {
			return m
		}
		return parts[1] + "=***"
	})
	return masked
}

func maskFormBody(body string) string {
	pairs := strings.Split(body, "&")
	changed := false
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
			pairs[i] = kv[0] + "=***"
			changed = true
		}
	}
	if !changed {
		return body
	}
	return strings.Join(pairs, "&")
}

// SanitizeError redacts credentials inside *url.Error values before displaying or returning errors.
func SanitizeError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.URL != "" {
		maskedURL := MaskURLForDisplay(urlErr.URL)
		if maskedURL != urlErr.URL {
			cp := *urlErr
			cp.URL = maskedURL
			return &cp
		}
	}
	return err
}

// MaskJSONBody masks string values of sensitive JSON keys for terminal display while preserving placeholders.
func MaskJSONBody(body string) string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (!strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[")) {
		return body
	}
	var root interface{}
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		return body
	}
	if !redactJSONNode(root) {
		return body
	}
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return body
	}
	return string(data)
}

func redactJSONNode(node interface{}) bool {
	changed := false
	switch v := node.(type) {
	case map[string]interface{}:
		for k, val := range v {
			if IsSensitiveJSONKey(k) {
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" && !IsPlaceholderOnly(s) {
					v[k] = "***"
					changed = true
					continue
				}
			}
			if redactJSONNode(val) {
				changed = true
			}
		}
	case []interface{}:
		for _, item := range v {
			if redactJSONNode(item) {
				changed = true
			}
		}
	}
	return changed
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
		return nil //nolint:nilerr // non-JSON body: nothing to validate
	}
	return walkJSONSecrets(root)
}

// ValidateNoLiteralBodySecrets checks JSON or form-urlencoded request bodies for literal credential values.
func ValidateNoLiteralBodySecrets(body string, headers map[string]string) error {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return ValidateNoLiteralJSONSecrets(body)
	}
	if IsFormBody(body, headers) {
		for _, pair := range strings.Split(body, "&") {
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
				return fmt.Errorf("refusing to store literal credential in form body field %q; use a {{VAR}} placeholder instead", key)
			}
		}
	}
	return nil
}

// IsFormBody reports whether body and headers represent URL-encoded form parameters.
func IsFormBody(body string, headers map[string]string) bool {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "<") {
		return false
	}
	for k, v := range headers {
		if strings.EqualFold(k, "content-type") && strings.Contains(strings.ToLower(v), "application/x-www-form-urlencoded") {
			return true
		}
	}
	return !strings.ContainsAny(trimmed, "\r\n ") && strings.Contains(trimmed, "=")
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
