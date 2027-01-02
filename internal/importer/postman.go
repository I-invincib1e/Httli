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

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
)

var postmanPathVarRe = regexp.MustCompile(`(^|/)(:[A-Za-z_][A-Za-z0-9_-]*)`)

// PostmanOptions controls how Postman Collection v2.1 items map into Httli namespaces and connections.
type PostmanOptions struct {
	Namespace               string
	IncludeCollectionPrefix bool
	ConnectionName          string
	InferConnections        bool
}

// PostmanEnvironment represents a parsed Postman Environment JSON export.
type PostmanEnvironment struct {
	ID        string             `json:"id,omitempty"`
	Name      string             `json:"name"`
	Variables []ImportedVariable `json:"variables"`
}

type postmanCollection struct {
	Info     postmanInfo       `json:"info"`
	Item     []postmanItem     `json:"item"`
	Auth     *postmanAuth      `json:"auth,omitempty"`
	Variable []postmanVariable `json:"variable,omitempty"`
}

type postmanInfo struct {
	PostmanID   string      `json:"_postman_id,omitempty"`
	Name        string      `json:"name"`
	Description postmanText `json:"description,omitempty"`
	Schema      string      `json:"schema"`
}

type postmanItem struct {
	Name        string            `json:"name"`
	Description postmanText       `json:"description,omitempty"`
	Item        []postmanItem     `json:"item,omitempty"`
	Request     *postmanRequest   `json:"request,omitempty"`
	Auth        *postmanAuth      `json:"auth,omitempty"`
	Variable    []postmanVariable `json:"variable,omitempty"`
}

type postmanRequest struct {
	Method      string         `json:"method"`
	Header      postmanHeaders `json:"header,omitempty"`
	Body        *postmanBody   `json:"body,omitempty"`
	URL         *postmanURL    `json:"url,omitempty"`
	Auth        *postmanAuth   `json:"auth,omitempty"`
	Description postmanText    `json:"description,omitempty"`
}

func (r *postmanRequest) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var rawURL string
		if err := json.Unmarshal(trimmed, &rawURL); err != nil {
			return err
		}
		r.Method = "GET"
		r.URL = &postmanURL{Raw: rawURL}
		return nil
	}
	type rawReq postmanRequest
	var decoded rawReq
	if err := json.Unmarshal(trimmed, &decoded); err != nil {
		return err
	}
	*r = postmanRequest(decoded)
	return nil
}

type postmanText string

func (t *postmanText) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*t = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*t = postmanText(s)
		return nil
	}
	var obj struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(trimmed, &obj); err == nil {
		*t = postmanText(obj.Content)
		return nil
	}
	return nil
}

type postmanHeaders []postmanKV

func (h *postmanHeaders) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		var parsed []postmanKV
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if k, v, ok := strings.Cut(line, ":"); ok {
				parsed = append(parsed, postmanKV{
					Key:   strings.TrimSpace(k),
					Value: strings.TrimSpace(v),
				})
			}
		}
		*h = parsed
		return nil
	}
	var list []postmanKV
	if err := json.Unmarshal(trimmed, &list); err != nil {
		return err
	}
	*h = list
	return nil
}

type postmanKV struct {
	Key         string      `json:"key"`
	Value       string      `json:"value"`
	Type        string      `json:"type,omitempty"`
	Src         interface{} `json:"src,omitempty"`
	Disabled    bool        `json:"disabled,omitempty"`
	Description postmanText `json:"description,omitempty"`
}

type postmanURL struct {
	Raw      string            `json:"raw"`
	Protocol string            `json:"protocol,omitempty"`
	Host     postmanStringList `json:"host,omitempty"`
	Port     string            `json:"port,omitempty"`
	Path     postmanStringList `json:"path,omitempty"`
	Query    []postmanKV       `json:"query,omitempty"`
	Variable []postmanKV       `json:"variable,omitempty"`
}

func (u *postmanURL) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		u.Raw = raw
		return nil
	}
	type rawURL struct {
		Raw      string            `json:"raw"`
		Protocol string            `json:"protocol,omitempty"`
		Host     postmanStringList `json:"host,omitempty"`
		Port     json.RawMessage   `json:"port,omitempty"`
		Path     postmanStringList `json:"path,omitempty"`
		Query    []postmanKV       `json:"query,omitempty"`
		Variable []postmanKV       `json:"variable,omitempty"`
	}
	var dec rawURL
	if err := json.Unmarshal(trimmed, &dec); err != nil {
		return err
	}
	u.Raw = dec.Raw
	u.Protocol = dec.Protocol
	u.Host = dec.Host
	u.Path = dec.Path
	u.Query = dec.Query
	u.Variable = dec.Variable
	if len(dec.Port) > 0 && !bytes.Equal(bytes.TrimSpace(dec.Port), []byte("null")) {
		var portStr string
		if err := json.Unmarshal(dec.Port, &portStr); err == nil {
			u.Port = portStr
		} else {
			u.Port = strings.Trim(string(dec.Port), `"`)
		}
	}
	return nil
}

type postmanStringList []string

func (s *postmanStringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return err
		}
		if single != "" {
			*s = []string{single}
		}
		return nil
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return err
	}
	out := make([]string, 0, len(rawItems))
	for _, item := range rawItems {
		item = bytes.TrimSpace(item)
		if len(item) == 0 || bytes.Equal(item, []byte("null")) {
			continue
		}
		if item[0] == '"' {
			var str string
			if err := json.Unmarshal(item, &str); err == nil {
				out = append(out, str)
			}
			continue
		}
		var seg struct {
			Value string `json:"value"`
		}
		if err := json.Unmarshal(item, &seg); err == nil && seg.Value != "" {
			out = append(out, seg.Value)
		}
	}
	*s = out
	return nil
}

type postmanAuth struct {
	Type   string           `json:"type"`
	Bearer postmanAuthAttrs `json:"bearer,omitempty"`
	Basic  postmanAuthAttrs `json:"basic,omitempty"`
	APIKey postmanAuthAttrs `json:"apikey,omitempty"`
	OAuth2 postmanAuthAttrs `json:"oauth2,omitempty"`
	Digest postmanAuthAttrs `json:"digest,omitempty"`
}

type postmanAuthAttrs []postmanAuthAttr

type postmanAuthAttr struct {
	Key   string      `json:"key"`
	Value interface{} `json:"value"`
	Type  string      `json:"type,omitempty"`
}

func (a *postmanAuthAttrs) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '[' {
		var list []postmanAuthAttr
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		*a = list
		return nil
	}
	if trimmed[0] == '{' {
		var obj map[string]interface{}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return err
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]postmanAuthAttr, 0, len(keys))
		for _, k := range keys {
			out = append(out, postmanAuthAttr{Key: k, Value: obj[k]})
		}
		*a = out
		return nil
	}
	return nil
}

func (a postmanAuthAttrs) get(key string) string {
	for _, attr := range a {
		if strings.EqualFold(strings.TrimSpace(attr.Key), key) {
			if attr.Value == nil {
				return ""
			}
			return strings.TrimSpace(fmt.Sprint(attr.Value))
		}
	}
	return ""
}

type postmanBody struct {
	Mode       string                 `json:"mode"`
	Raw        string                 `json:"raw,omitempty"`
	URLEncoded []postmanKV            `json:"urlencoded,omitempty"`
	FormData   []postmanKV            `json:"formdata,omitempty"`
	GraphQL    *postmanGraphQLBody    `json:"graphql,omitempty"`
	Options    map[string]interface{} `json:"options,omitempty"`
}

type postmanGraphQLBody struct {
	Query     string `json:"query"`
	Variables string `json:"variables,omitempty"`
}

type postmanVariable struct {
	Key      string      `json:"key"`
	Value    interface{} `json:"value"`
	Type     string      `json:"type,omitempty"`
	Disabled bool        `json:"disabled,omitempty"`
}

// ImportPostmanCollection parses a Postman Collection v2.1 JSON document and converts
// folders, requests, headers, auth, query parameters, and variables into secret-free Httli models.
func ImportPostmanCollection(data []byte, opts PostmanOptions) (*ImportResult, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty Postman collection payload")
	}

	var rawCheck map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawCheck); err != nil {
		return nil, fmt.Errorf("invalid Postman collection JSON: %w", err)
	}
	if _, hasItem := rawCheck["item"]; !hasItem {
		if _, hasInfo := rawCheck["info"]; !hasInfo {
			return nil, errors.New("unrecognized Postman collection format: missing info and item fields")
		}
	}

	var col postmanCollection
	if err := json.Unmarshal(trimmed, &col); err != nil {
		return nil, fmt.Errorf("decode Postman collection: %w", err)
	}

	if schema := strings.TrimSpace(col.Info.Schema); schema != "" &&
		!strings.Contains(schema, "v2.1") && !strings.Contains(schema, "v2.0") {
		return nil, fmt.Errorf("unsupported Postman collection schema %q (expected v2.1)", schema)
	}

	res := &ImportResult{
		Collection: domain.CollectionStorage{
			Requests: make(map[string]domain.RequestData),
		},
		Connections: domain.ConnectionsFile{
			Connections: make(map[string]domain.ConnectionProfile),
		},
	}

	seenVars := make(map[string]bool)
	addVar := func(v ImportedVariable) {
		key := strings.TrimSpace(v.Key)
		if key == "" {
			return
		}
		if !validPlaceholderRe.MatchString(key) {
			key = toEnvVarName(key)
		}
		v.Key = key
		if seenVars[key] {
			return
		}
		seenVars[key] = true
		res.Variables = append(res.Variables, v)
	}

	for _, v := range col.Variable {
		if v.Disabled {
			continue
		}
		val := ""
		if v.Value != nil {
			val = fmt.Sprint(v.Value)
		}
		isSec := strings.EqualFold(v.Type, "secret") || config.IsSensitiveEnvKey(v.Key) || config.IsSensitiveParam(v.Key)
		addVar(ImportedVariable{
			Key:      v.Key,
			Value:    val,
			IsSecret: isSec,
			Source:   "postman_collection",
		})
	}

	var rootPrefix []string
	if ns := strings.TrimSpace(opts.Namespace); ns != "" {
		rootPrefix = append(rootPrefix, ns)
	} else if opts.IncludeCollectionPrefix && strings.TrimSpace(col.Info.Name) != "" {
		rootPrefix = append(rootPrefix, col.Info.Name)
	}

	var walk func(items []postmanItem, folders []string, inheritedAuth *postmanAuth) error
	walk = func(items []postmanItem, folders []string, inheritedAuth *postmanAuth) error {
		for _, item := range items {
			effectiveAuth := mergePostmanAuth(inheritedAuth, item.Auth)

			for _, v := range item.Variable {
				if v.Disabled {
					continue
				}
				val := ""
				if v.Value != nil {
					val = fmt.Sprint(v.Value)
				}
				isSec := strings.EqualFold(v.Type, "secret") || config.IsSensitiveEnvKey(v.Key) || config.IsSensitiveParam(v.Key)
				addVar(ImportedVariable{
					Key:      v.Key,
					Value:    val,
					IsSecret: isSec,
					Source:   "postman_folder",
				})
			}

			// Folder node (has sub-items, or no request payload).
			if len(item.Item) > 0 || item.Request == nil {
				nextFolders := folders
				if strings.TrimSpace(item.Name) != "" {
					nextFolders = append(append([]string(nil), folders...), item.Name)
				}
				if len(item.Item) > 0 {
					if err := walk(item.Item, nextFolders, effectiveAuth); err != nil {
						return err
					}
				}
				continue
			}

			rd, reqVars, reqWarnings, err := convertPostmanRequest(item, effectiveAuth, opts.ConnectionName)
			if err != nil {
				return fmt.Errorf("request %q: %w", item.Name, err)
			}
			for _, rv := range reqVars {
				addVar(rv)
			}

			segments := make([]string, 0, len(folders)+1)
			segments = append(segments, folders...)
			segments = append(segments, item.Name)
			keyName := uniqueRequestName(res.Collection.Requests, joinNamespace(segments...))
			for _, w := range reqWarnings {
				res.Warnings = append(res.Warnings, fmt.Sprintf("request %q: %s", keyName, w))
			}
			res.Collection.Requests[keyName] = rd
		}
		return nil
	}

	if err := walk(col.Item, rootPrefix, col.Auth); err != nil {
		return nil, err
	}

	if opts.InferConnections {
		inferPostmanConnections(res, col.Info.Name, opts.ConnectionName)
	}

	if err := ValidateCollection(res.Collection); err != nil {
		return nil, err
	}
	res.Placeholders = collectResultPlaceholders(res)
	return res, nil
}

// ParsePostmanEnvironment parses a Postman Environment JSON file into typed variables
// with secret classification so values can be stored in .env or encrypted WorkspaceStore.
func ParsePostmanEnvironment(data []byte) (*PostmanEnvironment, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty Postman environment payload")
	}

	var raw struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Values []struct {
			Key     string      `json:"key"`
			Value   interface{} `json:"value"`
			Type    string      `json:"type"`
			Enabled *bool       `json:"enabled"`
		} `json:"values"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("invalid Postman environment JSON: %w", err)
	}
	if raw.Values == nil {
		return nil, errors.New("invalid Postman environment JSON: missing values array")
	}

	env := &PostmanEnvironment{
		ID:   strings.TrimSpace(raw.ID),
		Name: strings.TrimSpace(raw.Name),
	}
	for _, entry := range raw.Values {
		if entry.Enabled != nil && !*entry.Enabled {
			continue
		}
		key := strings.TrimSpace(entry.Key)
		if key == "" {
			continue
		}
		if !validPlaceholderRe.MatchString(key) {
			key = toEnvVarName(key)
		}
		val := ""
		if entry.Value != nil {
			val = fmt.Sprint(entry.Value)
		}
		isSec := strings.EqualFold(entry.Type, "secret") || config.IsSensitiveEnvKey(key) || config.IsSensitiveParam(key)
		env.Variables = append(env.Variables, ImportedVariable{
			Key:      key,
			Value:    val,
			IsSecret: isSec,
			Source:   "postman_env",
		})
	}
	return env, nil
}

func mergePostmanAuth(parent, child *postmanAuth) *postmanAuth {
	if child == nil {
		return parent
	}
	if strings.EqualFold(strings.TrimSpace(child.Type), "noauth") {
		return nil
	}
	return child
}

func convertPostmanRequest(item postmanItem, inheritedAuth *postmanAuth, connName string) (domain.RequestData, []ImportedVariable, []string, error) {
	req := item.Request
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}

	headers := make(map[string]string)
	for _, h := range req.Header {
		if h.Disabled {
			continue
		}
		k := strings.TrimSpace(h.Key)
		if k == "" {
			continue
		}
		config.SetHeaderCaseInsensitive(headers, k, h.Value)
	}

	rawURL, urlVars, extraSecretParams := buildPostmanURL(req.URL)
	body, contentType := buildPostmanBody(req.Body)
	if contentType != "" && !hasHeaderCI(headers, "Content-Type") {
		config.SetHeaderCaseInsensitive(headers, "Content-Type", contentType)
	}

	desc := strings.TrimSpace(string(req.Description))
	if desc == "" {
		desc = strings.TrimSpace(string(item.Description))
	}

	rd := domain.RequestData{
		Method:      method,
		URL:         rawURL,
		Headers:     headers,
		Body:        body,
		Description: desc,
		Connection:  strings.TrimSpace(connName),
	}

	for k, v := range rd.Headers {
		if strings.EqualFold(k, "accept") && strings.Contains(strings.ToLower(v), "text/event-stream") {
			rd.Stream = true
		}
	}

	effectiveAuth := mergePostmanAuth(inheritedAuth, req.Auth)
	var extraSecretHeaders []string
	var warnings []string
	if effectiveAuth != nil {
		authHeaders, authParams, authWarnings := applyPostmanAuth(&rd, effectiveAuth)
		extraSecretHeaders = append(extraSecretHeaders, authHeaders...)
		warnings = append(warnings, authWarnings...)
		for k, v := range authParams {
			extraSecretParams[k] = v
		}
	}

	// Sanitize query params marked sensitive by apikey auth in addition to standard sensitive params.
	if len(extraSecretParams) > 0 {
		rd.URL = sanitizeURLSecrets(rd.URL, extraSecretParams)
	}

	if _, err := SanitizeRequestData(&rd, extraSecretHeaders...); err != nil {
		return domain.RequestData{}, nil, nil, err
	}
	if len(rd.Headers) == 0 {
		rd.Headers = nil
	}
	return rd, urlVars, warnings, nil
}

func buildPostmanURL(u *postmanURL) (string, []ImportedVariable, map[string]bool) {
	extraSecretParams := make(map[string]bool)
	if u == nil {
		return "", nil, extraSecretParams
	}

	var vars []ImportedVariable
	for _, pv := range u.Variable {
		if pv.Disabled || strings.TrimSpace(pv.Key) == "" {
			continue
		}
		vars = append(vars, ImportedVariable{
			Key:      pv.Key,
			Value:    pv.Value,
			IsSecret: config.IsSensitiveParam(pv.Key) || config.IsSensitiveEnvKey(pv.Key),
			Source:   "postman_path_var",
		})
	}

	base := strings.TrimSpace(u.Raw)
	if base != "" {
		// If structured query entries exist, rebuild query string so disabled params are excluded cleanly.
		if len(u.Query) > 0 {
			pathOnly := base
			frag := ""
			if fIdx := strings.Index(pathOnly, "#"); fIdx != -1 {
				frag = pathOnly[fIdx:]
				pathOnly = pathOnly[:fIdx]
			}
			if qIdx := strings.Index(pathOnly, "?"); qIdx != -1 {
				pathOnly = pathOnly[:qIdx]
			}
			qStr := buildPostmanQueryString(u.Query)
			if qStr != "" {
				base = pathOnly + "?" + qStr + frag
			} else {
				base = pathOnly + frag
			}
		}
	} else {
		var b strings.Builder
		if strings.TrimSpace(u.Protocol) != "" {
			b.WriteString(strings.ToLower(strings.TrimSpace(u.Protocol)))
			b.WriteString("://")
		}
		if len(u.Host) > 0 {
			b.WriteString(strings.Join(u.Host, "."))
		}
		if strings.TrimSpace(u.Port) != "" {
			b.WriteByte(':')
			b.WriteString(strings.TrimSpace(u.Port))
		}
		if len(u.Path) > 0 {
			joinedPath := strings.TrimLeft(strings.Join(u.Path, "/"), "/")
			if joinedPath != "" {
				if b.Len() > 0 {
					b.WriteByte('/')
				}
				b.WriteString(joinedPath)
			}
		}
		if qStr := buildPostmanQueryString(u.Query); qStr != "" {
			b.WriteByte('?')
			b.WriteString(qStr)
		}
		base = b.String()
	}

	base = convertPostmanPathVars(base)
	return base, vars, extraSecretParams
}

func buildPostmanQueryString(params []postmanKV) string {
	var parts []string
	for _, q := range params {
		if q.Disabled {
			continue
		}
		k := strings.TrimSpace(q.Key)
		if k == "" {
			continue
		}
		encKey := url.QueryEscape(k)
		val := strings.TrimSpace(q.Value)
		var encVal string
		if config.IsPlaceholderOnly(val) || anyBracedPlaceholderRe.MatchString(val) {
			encVal = normalizeBracedPlaceholders(val)
		} else {
			encVal = url.QueryEscape(q.Value)
		}
		parts = append(parts, encKey+"="+encVal)
	}
	return strings.Join(parts, "&")
}

func convertPostmanPathVars(rawURL string) string {
	if !strings.Contains(rawURL, ":") {
		return rawURL
	}
	qPart := ""
	head := rawURL
	if qIdx := strings.IndexAny(head, "?#"); qIdx != -1 {
		qPart = head[qIdx:]
		head = head[:qIdx]
	}

	// Preserve scheme://authority without altering host:port; replace :varName only in path portion.
	prefix := ""
	pathPart := head
	if schemeIdx := strings.Index(head, "://"); schemeIdx != -1 {
		after := head[schemeIdx+3:]
		if slashIdx := strings.IndexByte(after, '/'); slashIdx != -1 {
			prefix = head[:schemeIdx+3+slashIdx]
			pathPart = after[slashIdx:]
		} else {
			return rawURL
		}
	}

	pathPart = postmanPathVarRe.ReplaceAllStringFunc(pathPart, func(m string) string {
		slash := ""
		tok := m
		if strings.HasPrefix(tok, "/") {
			slash = "/"
			tok = tok[1:]
		}
		name := strings.TrimPrefix(tok, ":")
		if validPlaceholderRe.MatchString(name) {
			return slash + "{{" + name + "}}"
		}
		return slash + "{{" + toEnvVarName(name) + "}}"
	})
	return prefix + pathPart + qPart
}

func buildPostmanBody(b *postmanBody) (body string, contentType string) {
	if b == nil {
		return "", ""
	}
	switch strings.ToLower(strings.TrimSpace(b.Mode)) {
	case "raw":
		lang := ""
		if b.Options != nil {
			if rawMap, ok := b.Options["raw"].(map[string]interface{}); ok {
				if l, ok := rawMap["language"].(string); ok {
					lang = strings.ToLower(strings.TrimSpace(l))
				}
			}
		}
		switch lang {
		case "json":
			contentType = "application/json"
		case "xml":
			contentType = "application/xml"
		case "html":
			contentType = "text/html"
		case "text":
			contentType = "text/plain"
		default:
			trimmed := strings.TrimSpace(b.Raw)
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
				contentType = "application/json"
			}
		}
		return b.Raw, contentType

	case "urlencoded":
		var parts []string
		for _, item := range b.URLEncoded {
			if item.Disabled || strings.TrimSpace(item.Key) == "" {
				continue
			}
			encKey := url.QueryEscape(strings.TrimSpace(item.Key))
			val := strings.TrimSpace(item.Value)
			var encVal string
			if config.IsPlaceholderOnly(val) || anyBracedPlaceholderRe.MatchString(val) {
				encVal = normalizeBracedPlaceholders(val)
			} else {
				encVal = url.QueryEscape(item.Value)
			}
			parts = append(parts, encKey+"="+encVal)
		}
		return strings.Join(parts, "&"), "application/x-www-form-urlencoded"

	case "formdata":
		fields := make(map[string]interface{})
		for _, item := range b.FormData {
			if item.Disabled || strings.TrimSpace(item.Key) == "" {
				continue
			}
			if strings.EqualFold(item.Type, "file") && item.Src != nil {
				fields[item.Key] = "@" + fmt.Sprint(item.Src)
			} else {
				fields[item.Key] = item.Value
			}
		}
		if len(fields) == 0 {
			return "", ""
		}
		data, err := json.Marshal(fields)
		if err != nil {
			return "", ""
		}
		return string(data), "multipart/form-data"

	case "graphql":
		if b.GraphQL == nil {
			return "", ""
		}
		payload := map[string]interface{}{
			"query": b.GraphQL.Query,
		}
		if strings.TrimSpace(b.GraphQL.Variables) != "" {
			var varsObj interface{}
			if err := json.Unmarshal([]byte(b.GraphQL.Variables), &varsObj); err == nil {
				payload["variables"] = varsObj
			} else {
				payload["variables"] = b.GraphQL.Variables
			}
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return "", ""
		}
		return string(data), "application/json"
	default:
		return "", ""
	}
}

func applyPostmanAuth(rd *domain.RequestData, auth *postmanAuth) (extraSecretHeaders []string, extraSecretParams map[string]bool, warnings []string) {
	extraSecretParams = make(map[string]bool)
	if auth == nil {
		return nil, extraSecretParams, nil
	}

	switch authType := strings.ToLower(strings.TrimSpace(auth.Type)); authType {
	case "", "noauth":
		return nil, extraSecretParams, nil

	case "bearer":
		tok := normalizeBracedPlaceholders(auth.Bearer.get("token"))
		if !config.IsPlaceholderOnly(tok) {
			tok = "{{API_TOKEN}}"
		}
		rd.BearerToken = tok

	case "basic":
		user := normalizeBracedPlaceholders(auth.Basic.get("username"))
		pass := normalizeBracedPlaceholders(auth.Basic.get("password"))
		if !config.IsPlaceholderOnly(user) {
			user = "{{API_USER}}"
		}
		if !config.IsPlaceholderOnly(pass) {
			pass = "{{API_PASS}}"
		}
		rd.BasicAuth = user + ":" + pass

	case "apikey":
		keyName := auth.APIKey.get("key")
		if keyName == "" {
			keyName = "X-API-Key"
		}
		val := normalizeBracedPlaceholders(auth.APIKey.get("value"))
		if !config.IsPlaceholderOnly(val) {
			val = "{{" + toEnvVarName(keyName) + "}}"
		}
		in := strings.ToLower(auth.APIKey.get("in"))
		if in == "query" {
			extraSecretParams[strings.ToLower(keyName)] = true
			sep := "?"
			if strings.Contains(rd.URL, "?") {
				sep = "&"
			}
			rd.URL += sep + url.QueryEscape(keyName) + "=" + val
		} else {
			extraSecretHeaders = append(extraSecretHeaders, keyName)
			config.SetHeaderCaseInsensitive(rd.Headers, keyName, val)
		}

	case "oauth2":
		tok := normalizeBracedPlaceholders(auth.OAuth2.get("accessToken"))
		if !config.IsPlaceholderOnly(tok) {
			tok = "{{API_TOKEN}}"
		}
		rd.BearerToken = tok

	case "digest":
		warnings = append(warnings, "Postman HTTP Digest auth is unsupported; auth omitted instead of downgrading to Basic auth")

	default:
		warnings = append(warnings, fmt.Sprintf("Postman auth type %q is unsupported and was omitted", authType))
	}
	return extraSecretHeaders, extraSecretParams, warnings
}

func inferPostmanConnections(res *ImportResult, collectionName, preferredName string) {
	originSet := make(map[string]string)
	names := make([]string, 0, len(res.Collection.Requests))
	for n := range res.Collection.Requests {
		names = append(names, n)
	}
	sort.Strings(names)

	for _, name := range names {
		rd := res.Collection.Requests[name]
		u, err := url.Parse(rd.URL)
		if err != nil || u.Scheme == "" || u.Host == "" || strings.Contains(u.Host, "{{") {
			continue
		}
		origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
		if _, ok := originSet[origin]; !ok {
			connName := strings.TrimSpace(preferredName)
			if connName == "" {
				connName = slugify(collectionName)
			}
			if _, exists := res.Connections.Connections[connName]; exists {
				connName = slugify(u.Hostname())
			}
			for i := 2; ; i++ {
				if _, exists := res.Connections.Connections[connName]; !exists {
					break
				}
				connName = fmt.Sprintf("%s-%d", slugify(u.Hostname()), i)
			}
			originSet[origin] = connName
			host := strings.ToLower(u.Hostname())
			cp := domain.ConnectionProfile{
				Name:    connName,
				BaseURL: origin,
				Match: domain.MatchRule{
					ExactOrigins: []string{origin},
					Hosts:        []string{host},
				},
				AllowedHosts:  host,
				AllowLocalDev: isLoopbackHTTPURL(u),
			}
			SanitizeConnectionProfile(&cp)
			res.Connections.Connections[connName] = cp
		}
		if rd.Connection == "" {
			rd.Connection = originSet[origin]
			res.Collection.Requests[name] = rd
		}
	}
}

func isLoopbackHTTPURL(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost")
}

func hasHeaderCI(headers map[string]string, name string) bool {
	for k := range headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}
