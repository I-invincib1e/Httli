package exporter

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"gopkg.in/yaml.v3"
)

type openAPIExportDoc struct {
	OpenAPI    string                              `json:"openapi" yaml:"openapi"`
	Info       openAPIExportInfo                   `json:"info" yaml:"info"`
	Servers    []openAPIExportServer               `json:"servers,omitempty" yaml:"servers,omitempty"`
	Paths      map[string]map[string]openAPIOpSpec `json:"paths" yaml:"paths"`
	Components *openAPIExportComponents            `json:"components,omitempty" yaml:"components,omitempty"`
}

type openAPIExportInfo struct {
	Title   string `json:"title" yaml:"title"`
	Version string `json:"version" yaml:"version"`
}

type openAPIExportServer struct {
	URL         string `json:"url" yaml:"url"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

type openAPIExportComponents struct {
	SecuritySchemes map[string]openAPISecScheme `json:"securitySchemes,omitempty" yaml:"securitySchemes,omitempty"`
}

type openAPISecScheme struct {
	Type   string `json:"type" yaml:"type"`
	Scheme string `json:"scheme,omitempty" yaml:"scheme,omitempty"`
	Name   string `json:"name,omitempty" yaml:"name,omitempty"`
	In     string `json:"in,omitempty" yaml:"in,omitempty"`
}

type openAPIOpSpec struct {
	Tags        []string                       `json:"tags,omitempty" yaml:"tags,omitempty"`
	Summary     string                         `json:"summary,omitempty" yaml:"summary,omitempty"`
	Description string                         `json:"description,omitempty" yaml:"description,omitempty"`
	OperationID string                         `json:"operationId,omitempty" yaml:"operationId,omitempty"`
	Parameters  []openAPIParamSpec             `json:"parameters,omitempty" yaml:"parameters,omitempty"`
	RequestBody *openAPIReqBodySpec            `json:"requestBody,omitempty" yaml:"requestBody,omitempty"`
	Responses   map[string]openAPIResponseSpec `json:"responses" yaml:"responses"`
	Security    []map[string][]string          `json:"security,omitempty" yaml:"security,omitempty"`
}

type openAPIParamSpec struct {
	Name     string                 `json:"name" yaml:"name"`
	In       string                 `json:"in" yaml:"in"`
	Required bool                   `json:"required,omitempty" yaml:"required,omitempty"`
	Schema   map[string]interface{} `json:"schema" yaml:"schema"`
	Example  string                 `json:"example,omitempty" yaml:"example,omitempty"`
}

type openAPIReqBodySpec struct {
	Required bool                        `json:"required,omitempty" yaml:"required,omitempty"`
	Content  map[string]openAPIMediaSpec `json:"content" yaml:"content"`
}

type openAPIMediaSpec struct {
	Schema  map[string]interface{} `json:"schema,omitempty" yaml:"schema,omitempty"`
	Example interface{}            `json:"example,omitempty" yaml:"example,omitempty"`
}

type openAPIResponseSpec struct {
	Description string                      `json:"description" yaml:"description"`
	Content     map[string]openAPIMediaSpec `json:"content,omitempty" yaml:"content,omitempty"`
}

func exportOpenAPI(title string, items []ExportItem, asJSON bool) ([]byte, error) {
	doc := openAPIExportDoc{
		OpenAPI: "3.0.3",
		Info: openAPIExportInfo{
			Title:   title,
			Version: "1.0.0",
		},
		Paths: make(map[string]map[string]openAPIOpSpec),
	}

	serverSeen := make(map[string]struct{})
	secSchemes := make(map[string]openAPISecScheme)
	usedOpIDs := make(map[string]int)

	for _, it := range items {
		origin := strings.TrimSpace(it.BaseOrigin)
		if origin != "" && !strings.Contains(origin, "{{") {
			if _, ok := serverSeen[origin]; !ok {
				serverSeen[origin] = struct{}{}
				desc := ""
				if it.Connection != nil {
					desc = "Connection: " + it.Connection.Name
				}
				doc.Servers = append(doc.Servers, openAPIExportServer{
					URL:         origin,
					Description: desc,
				})
			}
		}

		pathTmpl, queryParams := extractOpenAPIPathAndQuery(it.PathSuffix)
		pathParams := extractCurlyOrTemplatedPathParams(pathTmpl)
		pathTmpl = normalizeOpenAPIPathParams(pathTmpl)

		method := strings.ToLower(strings.TrimSpace(it.Data.Method))
		if method == "" {
			method = "get"
		}

		opID := toOperationID(it.Name)
		usedOpIDs[opID]++
		if usedOpIDs[opID] > 1 {
			opID = opID + "_" + itoa(usedOpIDs[opID])
		}

		var tag string
		if slash := strings.IndexByte(it.Name, '/'); slash > 0 {
			tag = it.Name[:slash]
		}
		summary := strings.TrimSpace(it.Data.Description)
		if summary == "" {
			summary = it.Name
		}

		op := openAPIOpSpec{
			Summary:     summary,
			OperationID: opID,
			Parameters:  append(pathParams, queryParams...),
			Responses:   buildOpenAPIResponses(it.Data.Stream),
		}
		if tag != "" {
			op.Tags = []string{tag}
		}

		// Non-auth custom headers (excluding Content-Type / Authorization / sensitive auth headers)
		hdrKeys := make([]string, 0, len(it.Data.Headers))
		for k := range it.Data.Headers {
			hdrKeys = append(hdrKeys, k)
		}
		sort.Strings(hdrKeys)
		for _, k := range hdrKeys {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "content-type" || lk == "authorization" || lk == "proxy-authorization" {
				continue
			}
			if config.IsSensitiveHeader(k) {
				schemeKey := "apiKey_" + sanitizeSchemeKey(k)
				secSchemes[schemeKey] = openAPISecScheme{
					Type: "apiKey",
					Name: k,
					In:   "header",
				}
				op.Security = append(op.Security, map[string][]string{schemeKey: {}})
				continue
			}
			op.Parameters = append(op.Parameters, openAPIParamSpec{
				Name:    k,
				In:      "header",
				Schema:  map[string]interface{}{"type": "string"},
				Example: it.Data.Headers[k],
			})
		}

		if strings.TrimSpace(it.Data.BearerToken) != "" {
			secSchemes["bearerAuth"] = openAPISecScheme{Type: "http", Scheme: "bearer"}
			op.Security = append(op.Security, map[string][]string{"bearerAuth": {}})
		} else if strings.TrimSpace(it.Data.BasicAuth) != "" {
			secSchemes["basicAuth"] = openAPISecScheme{Type: "http", Scheme: "basic"}
			op.Security = append(op.Security, map[string][]string{"basicAuth": {}})
		} else if hasAuthHeader(it.Data.Headers, "bearer") {
			secSchemes["bearerAuth"] = openAPISecScheme{Type: "http", Scheme: "bearer"}
			op.Security = append(op.Security, map[string][]string{"bearerAuth": {}})
		} else if hasAuthHeader(it.Data.Headers, "basic") {
			secSchemes["basicAuth"] = openAPISecScheme{Type: "http", Scheme: "basic"}
			op.Security = append(op.Security, map[string][]string{"basicAuth": {}})
		}

		if strings.TrimSpace(it.Data.Body) != "" {
			op.RequestBody = buildOpenAPIReqBody(it.Data.Body, it.Data.Headers)
		}

		if doc.Paths[pathTmpl] == nil {
			doc.Paths[pathTmpl] = make(map[string]openAPIOpSpec)
		}
		if _, exists := doc.Paths[pathTmpl][method]; !exists {
			doc.Paths[pathTmpl][method] = op
		}
	}

	if len(doc.Servers) == 0 {
		doc.Servers = []openAPIExportServer{{URL: "https://api.example.com", Description: "Placeholder server URL"}}
	}
	sort.Slice(doc.Servers, func(i, j int) bool { return doc.Servers[i].URL < doc.Servers[j].URL })
	if len(secSchemes) > 0 {
		doc.Components = &openAPIExportComponents{SecuritySchemes: secSchemes}
	}

	if asJSON {
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(raw, '\n'), nil
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func extractOpenAPIPathAndQuery(suffix string) (string, []openAPIParamSpec) {
	work := strings.TrimSpace(suffix)
	if hash := strings.IndexByte(work, '#'); hash >= 0 {
		work = work[:hash]
	}
	pathPart, rawQuery, hasQ := strings.Cut(work, "?")
	if pathPart == "" {
		pathPart = "/"
	}
	if !strings.HasPrefix(pathPart, "/") {
		pathPart = "/" + pathPart
	}

	var params []openAPIParamSpec
	if hasQ && rawQuery != "" {
		for _, pair := range strings.Split(rawQuery, "&") {
			k, v, hasEq := strings.Cut(pair, "=")
			if !hasEq && k == "" {
				continue
			}
			if dk, err := url.QueryUnescape(k); err == nil {
				k = dk
			}
			if dv, err := url.QueryUnescape(v); err == nil {
				v = dv
			}
			params = append(params, openAPIParamSpec{
				Name:    k,
				In:      "query",
				Schema:  map[string]interface{}{"type": "string"},
				Example: v,
			})
		}
	}
	return pathPart, params
}

func normalizeOpenAPIPathParams(p string) string {
	// Convert {{USER_ID}} path placeholders into OpenAPI {USER_ID} path templates.
	out := strings.ReplaceAll(p, "{{", "{")
	out = strings.ReplaceAll(out, "}}", "}")
	return out
}

func extractCurlyOrTemplatedPathParams(p string) []openAPIParamSpec {
	var params []openAPIParamSpec
	seen := make(map[string]bool)
	norm := normalizeOpenAPIPathParams(p)
	for {
		start := strings.IndexByte(norm, '{')
		if start < 0 {
			break
		}
		end := strings.IndexByte(norm[start+1:], '}')
		if end < 0 {
			break
		}
		name := strings.TrimSpace(norm[start+1 : start+1+end])
		norm = norm[start+1+end+1:]
		if name != "" && !seen[name] {
			seen[name] = true
			params = append(params, openAPIParamSpec{
				Name:     name,
				In:       "path",
				Required: true,
				Schema:   map[string]interface{}{"type": "string"},
			})
		}
	}
	return params
}

func buildOpenAPIReqBody(body string, headers map[string]string) *openAPIReqBodySpec {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil
	}
	ct := ""
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), "content-type") {
			ct = strings.TrimSpace(strings.SplitN(v, ";", 2)[0])
			break
		}
	}

	var parsedJSON interface{}
	if json.Unmarshal([]byte(trimmed), &parsedJSON) == nil {
		if ct == "" {
			ct = "application/json"
		}
		return &openAPIReqBodySpec{
			Required: true,
			Content: map[string]openAPIMediaSpec{
				ct: {
					Schema:  inferJSONSchema(parsedJSON),
					Example: parsedJSON,
				},
			},
		}
	}

	if config.IsFormBody(trimmed, headers) {
		if ct == "" {
			ct = "application/x-www-form-urlencoded"
		}
		props := make(map[string]interface{})
		for _, pair := range strings.Split(trimmed, "&") {
			k, _, hasEq := strings.Cut(pair, "=")
			if !hasEq || k == "" {
				continue
			}
			if dk, err := url.QueryUnescape(k); err == nil {
				k = dk
			}
			props[k] = map[string]interface{}{"type": "string"}
		}
		return &openAPIReqBodySpec{
			Required: true,
			Content: map[string]openAPIMediaSpec{
				ct: {
					Schema: map[string]interface{}{
						"type":       "object",
						"properties": props,
					},
				},
			},
		}
	}

	if ct == "" {
		ct = "text/plain"
	}
	return &openAPIReqBodySpec{
		Required: true,
		Content: map[string]openAPIMediaSpec{
			ct: {
				Schema:  map[string]interface{}{"type": "string"},
				Example: trimmed,
			},
		},
	}
}

func inferJSONSchema(v interface{}) map[string]interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		props := make(map[string]interface{}, len(val))
		for k, child := range val {
			props[k] = inferJSONSchema(child)
		}
		return map[string]interface{}{
			"type":       "object",
			"properties": props,
		}
	case []interface{}:
		itemSchema := map[string]interface{}{"type": "string"}
		if len(val) > 0 {
			itemSchema = inferJSONSchema(val[0])
		}
		return map[string]interface{}{
			"type":  "array",
			"items": itemSchema,
		}
	case bool:
		return map[string]interface{}{"type": "boolean"}
	case float64:
		return map[string]interface{}{"type": "number"}
	default:
		return map[string]interface{}{"type": "string"}
	}
}

func buildOpenAPIResponses(isStream bool) map[string]openAPIResponseSpec {
	ct := "application/json"
	if isStream {
		ct = "text/event-stream"
	}
	return map[string]openAPIResponseSpec{
		"200": {
			Description: "Success",
			Content: map[string]openAPIMediaSpec{
				ct: {Schema: map[string]interface{}{"type": "object"}},
			},
		},
	}
}

func hasAuthHeader(headers map[string]string, prefix string) bool {
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), "authorization") {
			fields := strings.Fields(v)
			if len(fields) > 0 && strings.EqualFold(fields[0], prefix) {
				return true
			}
		}
	}
	return false
}

func toOperationID(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "request"
	}
	return res
}

func sanitizeSchemeKey(s string) string {
	return toOperationID(strings.ToLower(strings.TrimSpace(s)))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
