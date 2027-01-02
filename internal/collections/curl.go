package collections

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/workspace"
)

var placeholderExtractRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_]+)\s*\}\}`)

// ImportCurlCommand parses a curl command string, converts literal secrets into {{VAR}}
// placeholders, and saves it as a collection request. Returns the generated placeholder var names.
func ImportCurlCommand(rawName, rawCmd string) ([]string, error) {
	return ImportCurlCommandInWorkspace(nil, rawName, rawCmd)
}

// ImportCurlCommandInWorkspace parses a curl command string, converts literal secrets into {{VAR}}
// placeholders, and saves it into ws's collection storage.
func ImportCurlCommandInWorkspace(ws *workspace.Workspace, rawName, rawCmd string) ([]string, error) {
	tokens, err := tokenizeShell(rawCmd)
	if err != nil {
		return nil, fmt.Errorf("invalid curl syntax: %w", err)
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("empty curl command")
	}

	if strings.EqualFold(tokens[0], "curl") {
		tokens = tokens[1:]
	}

	cfg := &config.Config{
		Method:  "",
		Headers: make(map[string]string),
	}

	var bodyParts []string
	var urlArg string
	useGet := false
	usedURLEncode := false

	takeNext := func(i *int, inline string) (string, error) {
		if inline != "" {
			return inline, nil
		}
		if *i+1 >= len(tokens) {
			return "", fmt.Errorf("curl flag %s expects a value", tokens[*i])
		}
		*i++
		return tokens[*i], nil
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok == "-X" || tok == "--request":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			cfg.Method = strings.ToUpper(strings.TrimSpace(val))
		case strings.HasPrefix(tok, "--request="):
			cfg.Method = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(tok, "--request=")))
		case strings.HasPrefix(tok, "-X") && len(tok) > 2:
			cfg.Method = strings.ToUpper(strings.TrimSpace(tok[2:]))

		case tok == "-H" || tok == "--header":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			addCurlHeader(cfg, val)
		case strings.HasPrefix(tok, "--header="):
			addCurlHeader(cfg, strings.TrimPrefix(tok, "--header="))

		case tok == "-u" || tok == "--user":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			cfg.BasicAuth = val
		case strings.HasPrefix(tok, "--user="):
			cfg.BasicAuth = strings.TrimPrefix(tok, "--user=")

		case tok == "-A" || tok == "--user-agent":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			config.SetHeaderCaseInsensitive(cfg.Headers, "User-Agent", val)
		case tok == "-b" || tok == "--cookie":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			addCurlCookieFlag(cfg, val)
		case strings.HasPrefix(tok, "--cookie="):
			addCurlCookieFlag(cfg, strings.TrimPrefix(tok, "--cookie="))

		case tok == "-d" || tok == "--data" || tok == "--data-raw" || tok == "--data-binary" || tok == "--data-ascii":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			bodyParts = append(bodyParts, val)
		case strings.HasPrefix(tok, "--data=") || strings.HasPrefix(tok, "--data-raw=") || strings.HasPrefix(tok, "--data-binary=") || strings.HasPrefix(tok, "--data-ascii="):
			if _, rhs, ok := strings.Cut(tok, "="); ok {
				bodyParts = append(bodyParts, rhs)
			}
		case tok == "--data-urlencode":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			usedURLEncode = true
			bodyParts = append(bodyParts, formatCurlURLEncodedPart(val))
		case strings.HasPrefix(tok, "--data-urlencode="):
			usedURLEncode = true
			bodyParts = append(bodyParts, formatCurlURLEncodedPart(strings.TrimPrefix(tok, "--data-urlencode=")))
		case tok == "--json":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			bodyParts = append(bodyParts, val)
			if !hasHeaderCaseInsensitive(cfg.Headers, "Content-Type") {
				config.SetHeaderCaseInsensitive(cfg.Headers, "Content-Type", "application/json")
			}
			if !hasHeaderCaseInsensitive(cfg.Headers, "Accept") {
				config.SetHeaderCaseInsensitive(cfg.Headers, "Accept", "application/json")
			}
			if cfg.Method == "" {
				cfg.Method = "POST"
			}

		case tok == "--url":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			urlArg = val
		case strings.HasPrefix(tok, "--url="):
			urlArg = strings.TrimPrefix(tok, "--url=")

		case tok == "-L" || tok == "--location":
			cfg.FollowRedirects = true

		case tok == "-k" || tok == "--insecure":
			cfg.Insecure = true

		case tok == "--cacert":
			val, err := takeNext(&i, "")
			if err != nil {
				return nil, err
			}
			cfg.CACert = val
		case strings.HasPrefix(tok, "--cacert="):
			cfg.CACert = strings.TrimPrefix(tok, "--cacert=")

		case tok == "-G" || tok == "--get":
			useGet = true

		case tok == "-N" || tok == "--no-buffer":
			cfg.Stream = true

		// Ignore common curl flags taking one argument
		case tok == "-m" || tok == "--max-time" || tok == "--connect-timeout" || tok == "--retry" || tok == "-o" || tok == "--output":
			_, _ = takeNext(&i, "")

		// Ignore common boolean curl flags
		case strings.HasPrefix(tok, "-"):
			continue

		default:
			if urlArg == "" {
				urlArg = tok
			}
		}
	}

	if urlArg == "" {
		return nil, fmt.Errorf("no URL found in curl command")
	}
	cfg.URL = urlArg

	if len(bodyParts) > 0 {
		joined := strings.Join(bodyParts, "&")
		if useGet {
			sep := "?"
			if strings.Contains(cfg.URL, "?") {
				sep = "&"
			}
			cfg.URL = cfg.URL + sep + joined
			if cfg.Method == "" {
				cfg.Method = "GET"
			}
		} else {
			cfg.Body = joined
			if cfg.Method == "" {
				cfg.Method = "POST"
			}
			if !hasHeaderCaseInsensitive(cfg.Headers, "Content-Type") && (usedURLEncode || config.IsFormBody(cfg.Body, nil)) {
				config.SetHeaderCaseInsensitive(cfg.Headers, "Content-Type", "application/x-www-form-urlencoded")
			}
		}
	}
	if cfg.Method == "" {
		cfg.Method = "GET"
	}

	// Auto-detect streaming intent on SSE headers or "stream": true in JSON payloads
	for k, v := range cfg.Headers {
		if strings.EqualFold(k, "accept") && strings.Contains(strings.ToLower(v), "text/event-stream") {
			cfg.Stream = true
		}
	}
	if isJSONStreamEnabled(cfg.Body) {
		cfg.Stream = true
	}

	placeholders := sanitizeConfigToPlaceholders(cfg)
	if err := SaveRequestInWorkspace(ws, rawName, cfg); err != nil {
		return nil, err
	}
	return placeholders, nil
}

func hasHeaderCaseInsensitive(headers map[string]string, name string) bool {
	for k := range headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

func deleteHeaderCaseInsensitive(headers map[string]string, name string) {
	for k := range headers {
		if strings.EqualFold(k, name) {
			delete(headers, k)
		}
	}
}

func appendCookieHeader(cfg *config.Config, cookieVal string) {
	trimmed := strings.TrimSpace(cookieVal)
	if trimmed == "" {
		return
	}
	for k, existing := range cfg.Headers {
		if strings.EqualFold(k, "cookie") {
			if strings.TrimSpace(existing) != "" {
				cfg.Headers[k] = strings.TrimSpace(existing) + "; " + trimmed
			} else {
				cfg.Headers[k] = trimmed
			}
			return
		}
	}
	cfg.Headers["Cookie"] = trimmed
}

func addCurlCookieFlag(cfg *config.Config, val string) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return
	}
	// In curl, -b/--cookie without '=' refers to a cookie file path, not an inline Cookie header.
	if !strings.Contains(trimmed, "=") && !config.IsPlaceholderOnly(trimmed) {
		return
	}
	appendCookieHeader(cfg, trimmed)
}

func formatCurlURLEncodedPart(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if config.IsPlaceholderOnly(trimmed) {
		return trimmed
	}
	if strings.HasPrefix(raw, "=") {
		rhs := raw[1:]
		if config.IsPlaceholderOnly(strings.TrimSpace(rhs)) {
			return strings.TrimSpace(rhs)
		}
		return url.QueryEscape(rhs)
	}
	if name, rhs, ok := strings.Cut(raw, "="); ok {
		if config.IsPlaceholderOnly(strings.TrimSpace(rhs)) {
			return name + "=" + strings.TrimSpace(rhs)
		}
		return name + "=" + url.QueryEscape(rhs)
	}
	return url.QueryEscape(raw)
}

func addCurlHeader(cfg *config.Config, raw string) {
	k, v, ok := strings.Cut(raw, ":")
	if !ok {
		return
	}
	k = strings.TrimSpace(k)
	v = strings.TrimSpace(v)
	if k == "" {
		return
	}
	if strings.EqualFold(k, "authorization") {
		fields := strings.Fields(v)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Bearer") {
			deleteHeaderCaseInsensitive(cfg.Headers, "authorization")
			cfg.BearerToken = strings.Join(fields[1:], " ")
			return
		}
	}
	if strings.EqualFold(k, "cookie") {
		appendCookieHeader(cfg, v)
		return
	}
	config.SetHeaderCaseInsensitive(cfg.Headers, k, v)
}

func isJSONStreamEnabled(body string) bool {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return false
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return false
	}
	v, ok := m["stream"].(bool)
	return ok && v
}

func sanitizeConfigToPlaceholders(cfg *config.Config) []string {
	var generated []string
	seen := make(map[string]bool)
	addVar := func(name string) {
		if !seen[name] {
			seen[name] = true
			generated = append(generated, name)
		}
	}

	if strings.TrimSpace(cfg.BearerToken) != "" && !config.IsPlaceholderOnly(cfg.BearerToken) {
		cfg.BearerToken = "{{API_TOKEN}}"
		addVar("API_TOKEN")
	}

	if strings.TrimSpace(cfg.BasicAuth) != "" && !config.IsPlaceholderOnly(cfg.BasicAuth) {
		parts := strings.SplitN(cfg.BasicAuth, ":", 2)
		userPart := "{{API_USER}}"
		passPart := "{{API_PASS}}"
		if len(parts) == 2 {
			if config.IsPlaceholderOnly(parts[0]) {
				userPart = parts[0]
			} else {
				addVar("API_USER")
			}
			if strings.TrimSpace(parts[1]) == "" {
				passPart = ""
			} else if config.IsPlaceholderOnly(parts[1]) {
				passPart = parts[1]
			} else {
				addVar("API_PASS")
			}
			cfg.BasicAuth = userPart + ":" + passPart
		} else {
			cfg.BasicAuth = "{{API_USER}}:{{API_PASS}}"
			addVar("API_USER")
			addVar("API_PASS")
		}
	}

	for k, v := range cfg.Headers {
		if !config.IsSensitiveHeader(k) || strings.TrimSpace(v) == "" || config.IsPlaceholderOnly(v) {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "authorization", "proxy-authorization":
			fields := strings.Fields(v)
			if len(fields) >= 2 {
				rest := strings.Join(fields[1:], " ")
				if !config.IsPlaceholderOnly(rest) {
					cfg.Headers[k] = fields[0] + " {{API_TOKEN}}"
					addVar("API_TOKEN")
				}
			} else {
				cfg.Headers[k] = "{{API_TOKEN}}"
				addVar("API_TOKEN")
			}
		case "cookie", "cookie2":
			parts := strings.Split(v, ";")
			for idx, part := range parts {
				trimmed := strings.TrimSpace(part)
				if trimmed == "" {
					continue
				}
				if ck, cv, ok := strings.Cut(trimmed, "="); ok {
					ck = strings.TrimSpace(ck)
					cv = strings.TrimSpace(cv)
					if cv != "" && !config.IsPlaceholderOnly(cv) {
						varName := "COOKIE_" + toEnvVarName(ck)
						parts[idx] = " " + ck + "={{" + varName + "}}"
						if idx == 0 {
							parts[idx] = ck + "={{" + varName + "}}"
						}
						addVar(varName)
					}
				} else if !config.IsPlaceholderOnly(trimmed) {
					parts[idx] = "{{SESSION_COOKIE}}"
					addVar("SESSION_COOKIE")
				}
			}
			cfg.Headers[k] = strings.Join(parts, ";")
		default:
			varName := toEnvVarName(k)
			cfg.Headers[k] = "{{" + varName + "}}"
			addVar(varName)
		}
	}

	// Sanitize URL userinfo and sensitive query params
	if parsed, err := url.Parse(cfg.URL); err == nil {
		urlChanged := false
		if parsed.User != nil {
			uName := parsed.User.Username()
			_, hasPass := parsed.User.Password()
			if uName != "" && !config.IsPlaceholderOnly(uName) {
				uName = "{{URL_USER}}"
				addVar("URL_USER")
				urlChanged = true
			}
			if hasPass {
				addVar("URL_PASS")
				cfg.URL = replaceRawUserinfo(cfg.URL, uName+":{{URL_PASS}}")
			} else if urlChanged {
				cfg.URL = replaceRawUserinfo(cfg.URL, uName)
			}
		}
	}
	if qIdx := strings.Index(cfg.URL, "?"); qIdx != -1 {
		prefix := cfg.URL[:qIdx+1]
		rawQ := cfg.URL[qIdx+1:]
		frag := ""
		if fIdx := strings.Index(rawQ, "#"); fIdx != -1 {
			frag = rawQ[fIdx:]
			rawQ = rawQ[:fIdx]
		}
		if sanitizedQ, qChanged := sanitizeEncodedParams(rawQ, addVar); qChanged {
			cfg.URL = prefix + sanitizedQ + frag
		}
	}

	// Sanitize sensitive keys in JSON or form-urlencoded bodies
	trimmedBody := strings.TrimSpace(cfg.Body)
	if strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
		var bodyObj interface{}
		if err := json.Unmarshal([]byte(trimmedBody), &bodyObj); err == nil {
			if sanitizeJSONPlaceholders(bodyObj, addVar) {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(bodyObj); err == nil {
					cfg.Body = strings.TrimSpace(buf.String())
				}
			}
		}
	} else if config.IsFormBody(cfg.Body, cfg.Headers) {
		if sanitizedForm, changed := sanitizeEncodedParams(cfg.Body, addVar); changed {
			cfg.Body = sanitizedForm
		}
	}

	sort.Strings(generated)
	return generated
}

func sanitizeEncodedParams(raw string, addVar func(string)) (string, bool) {
	pairs := strings.Split(raw, "&")
	changed := false
	for idx, pair := range pairs {
		qk, qv, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(qv) == "" {
			continue
		}
		decKey := qk
		if u, uErr := url.QueryUnescape(qk); uErr == nil {
			decKey = u
		}
		decVal := qv
		if u, uErr := url.QueryUnescape(qv); uErr == nil {
			decVal = u
		}
		if strings.TrimSpace(decVal) == "" {
			continue
		}
		if config.IsSensitiveParam(decKey) && !config.IsPlaceholderOnly(decVal) {
			varName := toEnvVarName(decKey)
			pairs[idx] = qk + "={{" + varName + "}}"
			addVar(varName)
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

func sanitizeJSONPlaceholders(v interface{}, addVar func(string)) bool {
	changed := false
	switch node := v.(type) {
	case map[string]interface{}:
		for k, val := range node {
			if config.IsSensitiveJSONKey(k) {
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" && !config.IsPlaceholderOnly(s) {
					varName := toEnvVarName(k)
					node[k] = "{{" + varName + "}}"
					addVar(varName)
					changed = true
					continue
				}
			}
			if sanitizeJSONPlaceholders(val, addVar) {
				changed = true
			}
		}
	case []interface{}:
		for _, item := range node {
			if sanitizeJSONPlaceholders(item, addVar) {
				changed = true
			}
		}
	}
	return changed
}

func toEnvVarName(s string) string {
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToUpper(r))
			prevUnderscore = false
		} else if !prevUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			prevUnderscore = true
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

// tokenizeShell splits a pasted curl command into arguments, supporting single quotes,
// double quotes, ANSI-C $'...' quotes, and \<newline> line continuations.
func tokenizeShell(input string) ([]string, error) {
	// Normalize line continuations first
	normalized := strings.ReplaceAll(input, "\\\r\n", " ")
	normalized = strings.ReplaceAll(normalized, "\\\n", " ")

	var tokens []string
	var cur strings.Builder
	hasToken := false

	const (
		stateNormal = iota
		stateSingle
		stateDouble
		stateDollarSingle
	)
	state := stateNormal

	for i := 0; i < len(normalized); i++ {
		ch := normalized[i]
		switch state {
		case stateNormal:
			switch {
			case unicode.IsSpace(rune(ch)):
				if hasToken {
					tokens = append(tokens, cur.String())
					cur.Reset()
					hasToken = false
				}
			case ch == '\'':
				state = stateSingle
				hasToken = true
			case ch == '"':
				state = stateDouble
				hasToken = true
			case ch == '$' && i+1 < len(normalized) && normalized[i+1] == '\'':
				state = stateDollarSingle
				hasToken = true
				i++
			case ch == '\\':
				hasToken = true
				if i+1 < len(normalized) {
					i++
					cur.WriteByte(normalized[i])
				}
			default:
				hasToken = true
				cur.WriteByte(ch)
			}
		case stateSingle:
			if ch == '\'' {
				state = stateNormal
			} else {
				cur.WriteByte(ch)
			}
		case stateDouble:
			if ch == '"' {
				state = stateNormal
			} else if ch == '\\' && i+1 < len(normalized) {
				next := normalized[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' {
					cur.WriteByte(next)
					i++
				} else {
					cur.WriteByte(ch)
				}
			} else {
				cur.WriteByte(ch)
			}
		case stateDollarSingle:
			if ch == '\'' {
				state = stateNormal
			} else if ch == '\\' && i+1 < len(normalized) {
				i++
				switch normalized[i] {
				case 'n':
					cur.WriteByte('\n')
				case 'r':
					cur.WriteByte('\r')
				case 't':
					cur.WriteByte('\t')
				default:
					cur.WriteByte(normalized[i])
				}
			} else {
				cur.WriteByte(ch)
			}
		}
	}

	if state != stateNormal {
		return nil, fmt.Errorf("unterminated quote in curl command")
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

// BuildSkillMarkdown emits a compact, token-efficient markdown reference of saved collections
// for AI coding agents without MCP schema bloat.
func BuildSkillMarkdown(prefix string) (string, error) {
	return BuildSkillMarkdownInWorkspace(nil, prefix)
}

// BuildSkillMarkdownInWorkspace emits a compact YAML-frontmatter SKILL.md reference
// of saved collections and connection profiles inside ws.
func BuildSkillMarkdownInWorkspace(ws *workspace.Workspace, prefix string) (string, error) {
	s, colErr := loadStorageFromWorkspace(ws)
	var names []string
	if colErr == nil && len(s.Requests) > 0 {
		for name := range s.Requests {
			if prefix == "" || strings.HasPrefix(name, prefix) {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			if ordered, oErr := resolveStorageExecutionOrder(s, names); oErr == nil {
				names = ordered
			} else {
				sort.Strings(names)
			}
		}
	}

	conns := loadSkillConnections(ws)
	if len(names) == 0 && (prefix != "" || len(conns) == 0) {
		if colErr != nil {
			return "", fmt.Errorf("no collections found: %w", colErr)
		}
		return "", fmt.Errorf("no saved requests found matching %q", prefix)
	}

	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("name: httli\n")
	b.WriteString("description: Execute and inspect saved API workflows and origin-locked connections via Httli CLI or MCP without leaking credentials.\n")
	b.WriteString("---\n\n")
	b.WriteString("# Httli Workspace Skill\n\n")
	b.WriteString("Use `httli` instead of raw `curl`; secrets resolve automatically and remain redacted from output:\n")
	b.WriteString("- Preview JSON schema first: `httli col run <name> --shape -q`\n")
	b.WriteString("- Extract fields cleanly: `httli col run <name> -x .path.to.field`\n")
	b.WriteString("- Bound large payloads: `httli col run <name> --max-bytes 2000 --format json`\n")
	b.WriteString("- Safe read-only check & diagnostics: `httli col run <name> --read-only --diag --usage`\n")
	b.WriteString("- Preview URL/headers without network call: `httli col run <name> --dry-run`\n")
	b.WriteString("- Compare environments: `httli diff <name> --envs dev,staging`\n")
	b.WriteString("- Invoke origin-locked profiles: `httli req @<conn>/path` or `--conn <name>`\n")
	b.WriteString("- Runner-locked MCP: `httli mcp` (stdio) or `POST /v1/workspaces/<ws>/mcp` (Bearer/PAT)\n\n")

	if len(names) > 0 {
		b.WriteString("## Endpoints\n")
		for _, name := range names {
			rd := s.Requests[name]
			vars := collectRequestPlaceholders(rd)
			var meta []string
			if rd.Connection != "" {
				meta = append(meta, "conn: "+rd.Connection)
			}
			if rd.Stream {
				meta = append(meta, "stream")
			}
			if len(vars) > 0 {
				meta = append(meta, "vars: "+strings.Join(vars, ", "))
			}
			metaStr := ""
			if len(meta) > 0 {
				metaStr = " (" + strings.Join(meta, "; ") + ")"
			}
			desc := ""
			if rd.Description != "" {
				desc = " — " + rd.Description
			}
			fmt.Fprintf(&b, "- `%s`: `%s %s`%s%s\n", name, rd.Method, config.MaskURLForDisplay(rd.URL), metaStr, desc)
		}
		b.WriteByte('\n')
	}

	if len(conns) > 0 {
		b.WriteString("## Connections\n")
		for _, prof := range conns {
			var parts []string
			if prof.BaseURL != "" {
				parts = append(parts, config.MaskURLForDisplay(prof.BaseURL))
			}
			if prof.DefaultEnv != "" {
				parts = append(parts, "env: "+prof.DefaultEnv)
			}
			if prof.ReadOnly {
				parts = append(parts, "read-only")
			}
			detail := strings.Join(parts, "; ")
			if detail != "" {
				detail = " (" + detail + ")"
			}
			usage := ""
			if prof.Usage != "" {
				usage = " — " + prof.Usage
			}
			fmt.Fprintf(&b, "- `%s` (`@%s/<path>`)%s%s\n", prof.Name, prof.Name, detail, usage)
		}
		b.WriteByte('\n')
	}

	return b.String(), nil
}

func loadSkillConnections(ws *workspace.Workspace) []domain.ConnectionProfile {
	path := storage.ConnectionsPath()
	if ws != nil {
		path = ws.ConnectionsPath()
	}
	if strings.TrimSpace(path) == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var cf domain.ConnectionsFile
	if err := json.Unmarshal(data, &cf); err != nil || len(cf.Connections) == 0 {
		return nil
	}
	names := make([]string, 0, len(cf.Connections))
	for k := range cf.Connections {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]domain.ConnectionProfile, 0, len(names))
	for _, k := range names {
		prof := cf.Connections[k]
		if prof.Name == "" {
			prof.Name = k
		}
		out = append(out, prof)
	}
	return out
}

func collectRequestPlaceholders(rd RequestData) []string {
	seen := make(map[string]bool)
	scan := func(s string) {
		for _, m := range placeholderExtractRe.FindAllStringSubmatch(s, -1) {
			if len(m) > 1 {
				seen[m[1]] = true
			}
		}
	}
	scan(rd.URL)
	for _, q := range rd.Query {
		scan(q)
	}
	scan(rd.Body)
	scan(rd.BearerToken)
	scan(rd.BasicAuth)
	for _, v := range rd.Headers {
		scan(v)
	}
	vars := make([]string, 0, len(seen))
	for k := range seen {
		vars = append(vars, k)
	}
	sort.Strings(vars)
	return vars
}
