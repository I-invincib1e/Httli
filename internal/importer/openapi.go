package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"gopkg.in/yaml.v3"
)

var openAPISingleBraceVarRe = regexp.MustCompile(`\{([^{}]+)\}`)

var openAPIHTTPMethods = []string{"get", "post", "put", "patch", "delete", "head", "options", "trace"}

// OpenAPIOptions controls how OpenAPI 3.0/3.1 JSON and YAML specifications map into
// Httli collections and connection profiles.
type OpenAPIOptions struct {
	Namespace      string
	ConnectionName string
	SkipDeprecated bool
}

type openAPIDocument struct {
	OpenAPI    string                     `yaml:"openapi" json:"openapi"`
	Info       openAPIInfo                `yaml:"info" json:"info"`
	Servers    []openAPIServer            `yaml:"servers" json:"servers"`
	Paths      map[string]openAPIPathItem `yaml:"paths" json:"paths"`
	Components openAPIComponents          `yaml:"components" json:"components"`
	Security   []map[string][]string      `yaml:"security" json:"security"`
}

type openAPIInfo struct {
	Title       string `yaml:"title" json:"title"`
	Description string `yaml:"description" json:"description"`
	Version     string `yaml:"version" json:"version"`
}

type openAPIServer struct {
	URL         string                           `yaml:"url" json:"url"`
	Description string                           `yaml:"description" json:"description"`
	Variables   map[string]openAPIServerVariable `yaml:"variables" json:"variables"`
}

type openAPIServerVariable struct {
	Default     string   `yaml:"default" json:"default"`
	Enum        []string `yaml:"enum" json:"enum"`
	Description string   `yaml:"description" json:"description"`
}

type openAPIPathItem struct {
	Ref        string             `yaml:"$ref" json:"$ref"`
	Parameters []openAPIParameter `yaml:"parameters" json:"parameters"`
	Get        *openAPIOperation  `yaml:"get" json:"get"`
	Post       *openAPIOperation  `yaml:"post" json:"post"`
	Put        *openAPIOperation  `yaml:"put" json:"put"`
	Patch      *openAPIOperation  `yaml:"patch" json:"patch"`
	Delete     *openAPIOperation  `yaml:"delete" json:"delete"`
	Head       *openAPIOperation  `yaml:"head" json:"head"`
	Options    *openAPIOperation  `yaml:"options" json:"options"`
	Trace      *openAPIOperation  `yaml:"trace" json:"trace"`
}

func (p *openAPIPathItem) operation(method string) *openAPIOperation {
	switch method {
	case "get":
		return p.Get
	case "post":
		return p.Post
	case "put":
		return p.Put
	case "patch":
		return p.Patch
	case "delete":
		return p.Delete
	case "head":
		return p.Head
	case "options":
		return p.Options
	case "trace":
		return p.Trace
	default:
		return nil
	}
}

type openAPIOperation struct {
	Tags        []string                   `yaml:"tags" json:"tags"`
	Summary     string                     `yaml:"summary" json:"summary"`
	Description string                     `yaml:"description" json:"description"`
	OperationID string                     `yaml:"operationId" json:"operationId"`
	Parameters  []openAPIParameter         `yaml:"parameters" json:"parameters"`
	RequestBody *openAPIRequestBody        `yaml:"requestBody" json:"requestBody"`
	Responses   map[string]openAPIResponse `yaml:"responses" json:"responses"`
	Deprecated  bool                       `yaml:"deprecated" json:"deprecated"`
	Security    []map[string][]string      `yaml:"security" json:"security"`
	HasSecurity bool                       `yaml:"-" json:"-"`
}

type openAPIParameter struct {
	Ref      string         `yaml:"$ref" json:"$ref"`
	Name     string         `yaml:"name" json:"name"`
	In       string         `yaml:"in" json:"in"`
	Required bool           `yaml:"required" json:"required"`
	Schema   *openAPISchema `yaml:"schema" json:"schema"`
	Example  interface{}    `yaml:"example" json:"example"`
}

type openAPIRequestBody struct {
	Ref      string                      `yaml:"$ref" json:"$ref"`
	Required bool                        `yaml:"required" json:"required"`
	Content  map[string]openAPIMediaType `yaml:"content" json:"content"`
}

type openAPIResponse struct {
	Ref     string                      `yaml:"$ref" json:"$ref"`
	Content map[string]openAPIMediaType `yaml:"content" json:"content"`
}

type openAPIMediaType struct {
	Schema   *openAPISchema            `yaml:"schema" json:"schema"`
	Example  interface{}               `yaml:"example" json:"example"`
	Examples map[string]openAPIExample `yaml:"examples" json:"examples"`
}

type openAPIExample struct {
	Ref   string      `yaml:"$ref" json:"$ref"`
	Value interface{} `yaml:"value" json:"value"`
}

type openAPISchema struct {
	Ref                  string                    `yaml:"$ref" json:"$ref"`
	Type                 openAPISchemaType         `yaml:"type" json:"type"`
	Format               string                    `yaml:"format" json:"format"`
	Enum                 []interface{}             `yaml:"enum" json:"enum"`
	Default              interface{}               `yaml:"default" json:"default"`
	Example              interface{}               `yaml:"example" json:"example"`
	Properties           map[string]*openAPISchema `yaml:"properties" json:"properties"`
	Items                *openAPISchema            `yaml:"items" json:"items"`
	AllOf                []*openAPISchema          `yaml:"allOf" json:"allOf"`
	OneOf                []*openAPISchema          `yaml:"oneOf" json:"oneOf"`
	AnyOf                []*openAPISchema          `yaml:"anyOf" json:"anyOf"`
	AdditionalProperties interface{}               `yaml:"additionalProperties" json:"additionalProperties"`
}

// openAPISchemaType handles both OpenAPI 3.0 string ("string") and OpenAPI 3.1 array (["string", "null"]).
type openAPISchemaType []string

func (t *openAPISchemaType) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		var s string
		if err := value.Decode(&s); err != nil {
			return err
		}
		if s != "" {
			*t = []string{s}
		}
	case yaml.DocumentNode, yaml.MappingNode, yaml.AliasNode:
		// Not a scalar/sequence type value; leave unset.
	case yaml.SequenceNode:
		var list []string
		if err := value.Decode(&list); err != nil {
			return err
		}
		*t = list
	}
	return nil
}

func (t openAPISchemaType) primary() string {
	for _, item := range t {
		if item != "null" && item != "" {
			return item
		}
	}
	if len(t) > 0 {
		return t[0]
	}
	return ""
}

type openAPIComponents struct {
	SecuritySchemes map[string]openAPISecurityScheme `yaml:"securitySchemes" json:"securitySchemes"`
}

type openAPISecurityScheme struct {
	Ref          string             `yaml:"$ref" json:"$ref"`
	Type         string             `yaml:"type" json:"type"`
	Description  string             `yaml:"description" json:"description"`
	Name         string             `yaml:"name" json:"name"`
	In           string             `yaml:"in" json:"in"`
	Scheme       string             `yaml:"scheme" json:"scheme"`
	BearerFormat string             `yaml:"bearerFormat" json:"bearerFormat"`
	Flows        *openAPIOAuthFlows `yaml:"flows" json:"flows"`
}

type openAPIOAuthFlows struct {
	Implicit          *openAPIOAuthFlow `yaml:"implicit" json:"implicit"`
	Password          *openAPIOAuthFlow `yaml:"password" json:"password"`
	ClientCredentials *openAPIOAuthFlow `yaml:"clientCredentials" json:"clientCredentials"`
	AuthorizationCode *openAPIOAuthFlow `yaml:"authorizationCode" json:"authorizationCode"`
}

type openAPIOAuthFlow struct {
	AuthorizationURL string            `yaml:"authorizationUrl" json:"authorizationUrl"`
	TokenURL         string            `yaml:"tokenUrl" json:"tokenUrl"`
	RefreshURL       string            `yaml:"refreshUrl" json:"refreshUrl"`
	Scopes           map[string]string `yaml:"scopes" json:"scopes"`
}

// ImportOpenAPI parses an OpenAPI 3.0 or 3.1 document (JSON or YAML) and generates
// secret-free Httli collection requests plus base ConnectionProfiles from servers
// and components.securitySchemes.
func ImportOpenAPI(data []byte, opts OpenAPIOptions) (*ImportResult, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty OpenAPI specification")
	}

	var rawDoc map[string]interface{}
	if err := yaml.Unmarshal(trimmed, &rawDoc); err != nil {
		return nil, fmt.Errorf("parse OpenAPI specification: %w", err)
	}
	if len(rawDoc) == 0 {
		return nil, errors.New("empty OpenAPI document")
	}

	var spec openAPIDocument
	if err := yaml.Unmarshal(trimmed, &spec); err != nil {
		return nil, fmt.Errorf("decode OpenAPI specification: %w", err)
	}

	ver := strings.TrimSpace(spec.OpenAPI)
	if !strings.HasPrefix(ver, "3.") {
		return nil, fmt.Errorf("unsupported OpenAPI version %q (expected 3.0.x or 3.1.x)", spec.OpenAPI)
	}

	markOperationSecurityFlags(rawDoc, &spec)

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

	schemes := resolveSecuritySchemes(rawDoc, spec.Components.SecuritySchemes)
	primaryAuth, primaryTLS := selectPrimaryConnectionSecurity(schemes, spec.Security)

	primaryConnName, primaryBaseURL, serverVars := buildOpenAPIConnections(&spec, opts, primaryAuth, primaryTLS, res)
	for _, sv := range serverVars {
		addVar(sv)
	}

	pathNames := make([]string, 0, len(spec.Paths))
	for p := range spec.Paths {
		pathNames = append(pathNames, p)
	}
	sort.Strings(pathNames)

	for _, pathPattern := range pathNames {
		pathItem := spec.Paths[pathPattern]
		if pathItem.Ref != "" {
			if resolved, ok := resolveRefStruct[openAPIPathItem](rawDoc, pathItem.Ref, nil); ok {
				pathItem = resolved
			}
		}

		for _, method := range openAPIHTTPMethods {
			op := pathItem.operation(method)
			if op == nil {
				continue
			}
			if opts.SkipDeprecated && op.Deprecated {
				continue
			}

			rd, opExtraSecretHeaders, opExtraSecretParams, err := buildOpenAPIOperation(
				rawDoc, pathPattern, method, pathItem.Parameters, op,
				spec.Security, schemes, primaryConnName, primaryBaseURL,
			)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", strings.ToUpper(method), pathPattern, err)
			}

			if len(opExtraSecretParams) > 0 {
				rd.URL = sanitizeURLSecrets(rd.URL, opExtraSecretParams)
			}
			if _, err := SanitizeRequestData(&rd, opExtraSecretHeaders...); err != nil {
				return nil, fmt.Errorf("%s %s: %w", strings.ToUpper(method), pathPattern, err)
			}
			if len(rd.Headers) == 0 {
				rd.Headers = nil
			}

			reqName := uniqueRequestName(res.Collection.Requests, openAPIRequestName(opts.Namespace, pathPattern, method, op))
			res.Collection.Requests[reqName] = rd
		}
	}

	if err := ValidateCollection(res.Collection); err != nil {
		return nil, err
	}
	res.Placeholders = collectResultPlaceholders(res)
	return res, nil
}

func markOperationSecurityFlags(rawDoc map[string]interface{}, spec *openAPIDocument) {
	rawPaths, ok := rawDoc["paths"].(map[string]interface{})
	if !ok {
		return
	}
	for pathKey, pathVal := range rawPaths {
		pathMap, ok := pathVal.(map[string]interface{})
		if !ok {
			continue
		}
		pi, exists := spec.Paths[pathKey]
		if !exists {
			continue
		}
		for _, method := range openAPIHTTPMethods {
			op := pi.operation(method)
			if op == nil {
				continue
			}
			if rawOp, ok := pathMap[method].(map[string]interface{}); ok {
				if _, hasSec := rawOp["security"]; hasSec {
					op.HasSecurity = true
				}
			}
		}
	}
}

func buildOpenAPIConnections(
	spec *openAPIDocument,
	opts OpenAPIOptions,
	primaryAuth *domain.AuthProfile,
	primaryTLS *domain.TLSProfile,
	res *ImportResult,
) (primaryConnName, primaryBaseURL string, vars []ImportedVariable) {
	baseName := strings.TrimSpace(opts.ConnectionName)
	if baseName == "" {
		baseName = slugify(spec.Info.Title)
	}
	if baseName == "" || baseName == "request" {
		baseName = "api"
	}

	if len(spec.Servers) == 0 {
		cp := domain.ConnectionProfile{
			Name:    baseName,
			BaseURL: "{{BASE_URL}}",
			Auth:    cloneAuthProfile(primaryAuth),
			TLS:     cloneTLSProfile(primaryTLS),
		}
		SanitizeConnectionProfile(&cp)
		res.Connections.Connections[baseName] = cp
		return baseName, "{{BASE_URL}}", nil
	}

	for idx, srv := range spec.Servers {
		templatedURL, concreteURL, srvVars := resolveOpenAPIServerURL(srv)
		vars = append(vars, srvVars...)

		connName := baseName
		if idx > 0 {
			suffix := slugify(srv.Description)
			if suffix == "" || suffix == "request" {
				if u, err := url.Parse(concreteURL); err == nil && u.Hostname() != "" {
					suffix = slugify(u.Hostname())
				} else {
					suffix = fmt.Sprintf("server-%d", idx+1)
				}
			}
			connName = baseName + "-" + suffix
		}
		for attempt := 2; ; attempt++ {
			if _, exists := res.Connections.Connections[connName]; !exists {
				break
			}
			connName = fmt.Sprintf("%s-%d", baseName, attempt)
		}

		cp := domain.ConnectionProfile{
			Name:    connName,
			BaseURL: templatedURL,
			Auth:    cloneAuthProfile(primaryAuth),
			TLS:     cloneTLSProfile(primaryTLS),
		}

		if u, err := url.Parse(concreteURL); err == nil && u.Scheme != "" && u.Host != "" && !strings.Contains(u.Host, "{{") {
			origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
			host := strings.ToLower(u.Hostname())
			cp.Match.ExactOrigins = []string{origin}
			cp.Match.Hosts = []string{host}
			cp.AllowedHosts = host
			cp.AllowLocalDev = isLoopbackHTTPURL(u)
			if cleanPath := strings.TrimRight(u.Path, "/"); cleanPath != "" {
				cp.Match.PathPrefixes = []string{cleanPath}
			}
		} else if u, err := url.Parse(templatedURL); err == nil && strings.TrimRight(u.Path, "/") != "" {
			cp.Match.PathPrefixes = []string{strings.TrimRight(u.Path, "/")}
		}

		SanitizeConnectionProfile(&cp)
		res.Connections.Connections[connName] = cp

		if idx == 0 {
			primaryConnName = connName
			primaryBaseURL = cp.BaseURL
		}
	}

	return primaryConnName, primaryBaseURL, vars
}

func resolveOpenAPIServerURL(srv openAPIServer) (templatedURL, concreteURL string, vars []ImportedVariable) {
	raw := strings.TrimSpace(srv.URL)
	if raw == "" {
		return "{{BASE_URL}}", "{{BASE_URL}}", nil
	}

	// Replace {var} with {{VAR_NAME}} for template URL, and default value for concrete origin matching.
	templatedURL = openAPISingleBraceVarRe.ReplaceAllStringFunc(raw, func(m string) string {
		name := strings.TrimSuffix(strings.TrimPrefix(m, "{"), "}")
		return "{{" + toEnvVarName(name) + "}}"
	})
	concreteURL = openAPISingleBraceVarRe.ReplaceAllStringFunc(raw, func(m string) string {
		name := strings.TrimSuffix(strings.TrimPrefix(m, "{"), "}")
		if v, ok := srv.Variables[name]; ok && strings.TrimSpace(v.Default) != "" {
			return strings.TrimSpace(v.Default)
		}
		return "{{" + toEnvVarName(name) + "}}"
	})

	varNames := make([]string, 0, len(srv.Variables))
	for k := range srv.Variables {
		varNames = append(varNames, k)
	}
	sort.Strings(varNames)
	for _, k := range varNames {
		v := srv.Variables[k]
		vars = append(vars, ImportedVariable{
			Key:      toEnvVarName(k),
			Value:    v.Default,
			IsSecret: config.IsSensitiveEnvKey(k) || config.IsSensitiveParam(k),
			Source:   "openapi_server",
		})
	}

	// Relative server URL (e.g. "/api/v1") needs {{BASE_URL}} host prefix.
	if strings.HasPrefix(templatedURL, "/") {
		templatedURL = "{{BASE_URL}}" + templatedURL
		concreteURL = "{{BASE_URL}}" + concreteURL
	}
	return templatedURL, concreteURL, vars
}

func resolveSecuritySchemes(rawDoc map[string]interface{}, schemes map[string]openAPISecurityScheme) map[string]openAPISecurityScheme {
	resolved := make(map[string]openAPISecurityScheme, len(schemes))
	for name, s := range schemes {
		if s.Ref != "" {
			if target, ok := resolveRefStruct[openAPISecurityScheme](rawDoc, s.Ref, nil); ok {
				s = target
			}
		}
		resolved[name] = s
	}
	return resolved
}

func selectPrimaryConnectionSecurity(
	schemes map[string]openAPISecurityScheme,
	globalSec []map[string][]string,
) (*domain.AuthProfile, *domain.TLSProfile) {
	if len(schemes) == 0 {
		return nil, nil
	}

	// Count bearer schemes so a single bearer scheme uses canonical API_TOKEN.
	bearerCount := 0
	for _, s := range schemes {
		if strings.EqualFold(s.Type, "http") && strings.EqualFold(s.Scheme, "bearer") {
			bearerCount++
		}
	}

	var tlsProfile *domain.TLSProfile
	sortedNames := make([]string, 0, len(schemes))
	for name, s := range schemes {
		sortedNames = append(sortedNames, name)
		if strings.EqualFold(s.Type, "mutualTLS") && tlsProfile == nil {
			tlsProfile = &domain.TLSProfile{
				ClientCert: "{{MTLS_CLIENT_CERT}}",
				ClientKey:  "{{MTLS_CLIENT_KEY}}",
			}
		}
	}
	sort.Strings(sortedNames)

	// Prefer the first scheme referenced by global security if present.
	orderedCandidates := make([]string, 0, len(sortedNames))
	seen := make(map[string]bool)
	if len(globalSec) > 0 {
		firstReq := make([]string, 0, len(globalSec[0]))
		for name := range globalSec[0] {
			firstReq = append(firstReq, name)
		}
		sort.Strings(firstReq)
		for _, name := range firstReq {
			if _, ok := schemes[name]; ok && !seen[name] {
				orderedCandidates = append(orderedCandidates, name)
				seen[name] = true
			}
		}
	}
	for _, name := range sortedNames {
		if !seen[name] {
			orderedCandidates = append(orderedCandidates, name)
		}
	}

	for _, name := range orderedCandidates {
		if ap := schemeToAuthProfile(name, schemes[name], bearerCount == 1); ap != nil {
			return ap, tlsProfile
		}
	}
	return nil, tlsProfile
}

func schemeToAuthProfile(schemeKey string, s openAPISecurityScheme, singleBearer bool) *domain.AuthProfile {
	switch strings.ToLower(strings.TrimSpace(s.Type)) {
	case "http":
		switch strings.ToLower(strings.TrimSpace(s.Scheme)) {
		case "bearer":
			return &domain.AuthProfile{
				Type:     "bearer",
				TokenRef: bearerTokenVarName(schemeKey, singleBearer),
			}
		case "basic":
			return &domain.AuthProfile{
				Type:     "basic",
				BasicRef: "API_BASIC_AUTH",
			}
		}
	case "apikey":
		headerName := s.Name
		if headerName == "" {
			headerName = "X-API-Key"
		}
		return &domain.AuthProfile{
			Type:       "api_key",
			HeaderName: headerName,
			TokenRef:   toEnvVarName(headerName),
		}
	case "oauth2":
		if s.Flows == nil {
			return &domain.AuthProfile{Type: "bearer", TokenRef: "API_TOKEN"}
		}
		prefix := toEnvVarName(schemeKey)
		if flow := s.Flows.ClientCredentials; flow != nil {
			return &domain.AuthProfile{
				Type:            "oauth2_cc",
				TokenURL:        flow.TokenURL,
				ClientIDRef:     prefix + "_CLIENT_ID",
				ClientSecretRef: prefix + "_CLIENT_SECRET",
				Scopes:          sortedScopeKeys(flow.Scopes),
				RefreshOn401:    true,
			}
		}
		if flow := s.Flows.Password; flow != nil {
			return &domain.AuthProfile{
				Type:            "oauth2_cc",
				TokenURL:        flow.TokenURL,
				ClientIDRef:     prefix + "_CLIENT_ID",
				ClientSecretRef: prefix + "_CLIENT_SECRET",
				Scopes:          sortedScopeKeys(flow.Scopes),
				RefreshOn401:    true,
			}
		}
		if flow := s.Flows.AuthorizationCode; flow != nil {
			return &domain.AuthProfile{
				Type:     "bearer",
				TokenURL: flow.TokenURL,
				TokenRef: prefix + "_TOKEN",
				Scopes:   sortedScopeKeys(flow.Scopes),
			}
		}
		if flow := s.Flows.Implicit; flow != nil {
			return &domain.AuthProfile{
				Type:     "bearer",
				TokenURL: flow.AuthorizationURL,
				TokenRef: prefix + "_TOKEN",
				Scopes:   sortedScopeKeys(flow.Scopes),
			}
		}
		return &domain.AuthProfile{Type: "bearer", TokenRef: "API_TOKEN"}
	case "openidconnect":
		return &domain.AuthProfile{
			Type:     "bearer",
			TokenRef: bearerTokenVarName(schemeKey, singleBearer),
		}
	}
	return nil
}

func bearerTokenVarName(schemeKey string, singleBearer bool) string {
	if singleBearer {
		return "API_TOKEN"
	}
	v := toEnvVarName(schemeKey)
	if strings.HasSuffix(v, "_TOKEN") || v == "API_TOKEN" {
		return v
	}
	return v + "_TOKEN"
}

func sortedScopeKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func buildOpenAPIOperation(
	rawDoc map[string]interface{},
	pathPattern string,
	method string,
	pathParams []openAPIParameter,
	op *openAPIOperation,
	globalSec []map[string][]string,
	schemes map[string]openAPISecurityScheme,
	connName string,
	baseURL string,
) (domain.RequestData, []string, map[string]bool, error) {
	headers := make(map[string]string)
	extraSecretHeaders := make([]string, 0)
	extraSecretParams := make(map[string]bool)

	mergedParams := mergeOpenAPIParameters(rawDoc, pathParams, op.Parameters)

	resolvedPath := openAPISingleBraceVarRe.ReplaceAllStringFunc(pathPattern, func(m string) string {
		name := strings.TrimSuffix(strings.TrimPrefix(m, "{"), "}")
		return "{{" + toEnvVarName(name) + "}}"
	})

	var queryParts []string
	var cookieParts []string

	for _, p := range mergedParams {
		switch strings.ToLower(strings.TrimSpace(p.In)) {
		case "query":
			if p.Name == "" {
				continue
			}
			val := extractParamValue(rawDoc, p)
			if isSensitiveImporterParam(p.Name) || val == "" {
				val = "{{" + toEnvVarName(p.Name) + "}}"
			}
			queryParts = append(queryParts, url.QueryEscape(p.Name)+"="+encodeOpenAPIQueryValue(val))
		case "header":
			if p.Name == "" {
				continue
			}
			val := extractParamValue(rawDoc, p)
			if isSensitiveImporterHeader(p.Name) || val == "" {
				val = "{{" + toEnvVarName(p.Name) + "}}"
			}
			config.SetHeaderCaseInsensitive(headers, p.Name, val)
		case "cookie":
			if p.Name == "" {
				continue
			}
			cookieParts = append(cookieParts, p.Name+"={{COOKIE_"+toEnvVarName(p.Name)+"}}")
		}
	}

	if len(cookieParts) > 0 {
		config.SetHeaderCaseInsensitive(headers, "Cookie", strings.Join(cookieParts, "; "))
	}

	fullURL := strings.TrimRight(baseURL, "/")
	if !strings.HasPrefix(resolvedPath, "/") {
		fullURL += "/"
	}
	fullURL += resolvedPath
	if len(queryParts) > 0 {
		sep := "?"
		if strings.Contains(fullURL, "?") {
			sep = "&"
		}
		fullURL += sep + strings.Join(queryParts, "&")
	}

	body, bodyCT := buildOpenAPIRequestBody(rawDoc, op.RequestBody)
	if bodyCT != "" && !hasHeaderCI(headers, "Content-Type") {
		config.SetHeaderCaseInsensitive(headers, "Content-Type", bodyCT)
	}

	stream := detectOpenAPIStream(rawDoc, op.Responses, headers)

	desc := strings.TrimSpace(op.Summary)
	if desc == "" {
		desc = strings.TrimSpace(op.Description)
	}

	rd := domain.RequestData{
		Method:      strings.ToUpper(method),
		URL:         fullURL,
		Headers:     headers,
		Body:        body,
		Stream:      stream,
		Description: desc,
		Connection:  connName,
	}

	effectiveSec := globalSec
	if op.HasSecurity {
		effectiveSec = op.Security
	}

	if len(effectiveSec) > 0 {
		bearerCount := 0
		for _, s := range schemes {
			if strings.EqualFold(s.Type, "http") && strings.EqualFold(s.Scheme, "bearer") {
				bearerCount++
			}
		}

		// Apply the first security requirement alternative cleanly (may contain 1+ schemes).
		reqSet := effectiveSec[0]
		reqNames := make([]string, 0, len(reqSet))
		for k := range reqSet {
			reqNames = append(reqNames, k)
		}
		sort.Strings(reqNames)

		for _, sName := range reqNames {
			scheme, ok := schemes[sName]
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(scheme.Type)) {
			case "http":
				switch strings.ToLower(strings.TrimSpace(scheme.Scheme)) {
				case "bearer":
					rd.BearerToken = "{{" + bearerTokenVarName(sName, bearerCount == 1) + "}}"
				case "basic":
					rd.BasicAuth = "{{API_USER}}:{{API_PASS}}"
				}
			case "apikey":
				keyName := scheme.Name
				if keyName == "" {
					keyName = "X-API-Key"
				}
				varRef := "{{" + toEnvVarName(keyName) + "}}"
				switch strings.ToLower(strings.TrimSpace(scheme.In)) {
				case "query":
					extraSecretParams[strings.ToLower(keyName)] = true
					sep := "?"
					if strings.Contains(rd.URL, "?") {
						sep = "&"
					}
					rd.URL += sep + url.QueryEscape(keyName) + "=" + varRef
				case "cookie":
					cookieVar := "{{COOKIE_" + toEnvVarName(keyName) + "}}"
					if existing, ok := rd.Headers["Cookie"]; ok && existing != "" {
						rd.Headers["Cookie"] = existing + "; " + keyName + "=" + cookieVar
					} else {
						config.SetHeaderCaseInsensitive(rd.Headers, "Cookie", keyName+"="+cookieVar)
					}
				default:
					extraSecretHeaders = append(extraSecretHeaders, keyName)
					config.SetHeaderCaseInsensitive(rd.Headers, keyName, varRef)
				}
			case "oauth2", "openidconnect":
				rd.BearerToken = "{{" + bearerTokenVarName(sName, bearerCount == 1) + "}}"
			}
		}
	}

	return rd, extraSecretHeaders, extraSecretParams, nil
}

func mergeOpenAPIParameters(rawDoc map[string]interface{}, pathParams, opParams []openAPIParameter) []openAPIParameter {
	resolve := func(p openAPIParameter) openAPIParameter {
		if p.Ref != "" {
			if target, ok := resolveRefStruct[openAPIParameter](rawDoc, p.Ref, nil); ok {
				return target
			}
		}
		return p
	}

	var ordered []string
	byKey := make(map[string]openAPIParameter)
	add := func(p openAPIParameter) {
		p = resolve(p)
		k := strings.ToLower(p.In) + ":" + p.Name
		if _, exists := byKey[k]; !exists {
			ordered = append(ordered, k)
		}
		byKey[k] = p
	}
	for _, p := range pathParams {
		add(p)
	}
	for _, p := range opParams {
		add(p)
	}

	out := make([]openAPIParameter, 0, len(ordered))
	for _, k := range ordered {
		out = append(out, byKey[k])
	}
	return out
}

func extractParamValue(rawDoc map[string]interface{}, p openAPIParameter) string {
	if p.Example != nil {
		return scalarToString(p.Example)
	}
	if p.Schema != nil {
		s := resolveSchema(rawDoc, p.Schema, nil)
		if s != nil {
			if s.Example != nil {
				return scalarToString(s.Example)
			}
			if s.Default != nil {
				return scalarToString(s.Default)
			}
			if len(s.Enum) > 0 && s.Enum[0] != nil {
				return scalarToString(s.Enum[0])
			}
		}
	}
	return ""
}

func encodeOpenAPIQueryValue(v string) string {
	if config.IsPlaceholderOnly(v) {
		return v
	}
	return url.QueryEscape(v)
}

func buildOpenAPIRequestBody(rawDoc map[string]interface{}, rb *openAPIRequestBody) (body, contentType string) {
	if rb == nil {
		return "", ""
	}
	if rb.Ref != "" {
		if resolved, ok := resolveRefStruct[openAPIRequestBody](rawDoc, rb.Ref, nil); ok {
			rb = &resolved
		}
	}
	if len(rb.Content) == 0 {
		return "", ""
	}

	selectedCT := selectMediaType(rb.Content)
	mt := rb.Content[selectedCT]

	var sample interface{}
	if mt.Example != nil {
		sample = normalizeYAMLValue(mt.Example)
	} else if len(mt.Examples) > 0 {
		exKeys := make([]string, 0, len(mt.Examples))
		for k := range mt.Examples {
			exKeys = append(exKeys, k)
		}
		sort.Strings(exKeys)
		ex := mt.Examples[exKeys[0]]
		if ex.Ref != "" {
			if resolvedEx, ok := resolveRefStruct[openAPIExample](rawDoc, ex.Ref, nil); ok {
				ex = resolvedEx
			}
		}
		if ex.Value != nil {
			sample = normalizeYAMLValue(ex.Value)
		}
	} else if mt.Schema != nil {
		sample = synthesizeSchemaSample(rawDoc, mt.Schema, 0, make(map[string]bool))
	}

	if sample == nil {
		return "", selectedCT
	}

	lowerCT := strings.ToLower(selectedCT)
	if strings.Contains(lowerCT, "application/x-www-form-urlencoded") {
		if obj, ok := sample.(map[string]interface{}); ok {
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				vStr := scalarToString(obj[k])
				if config.IsPlaceholderOnly(vStr) {
					parts = append(parts, url.QueryEscape(k)+"="+vStr)
				} else {
					parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(vStr))
				}
			}
			return strings.Join(parts, "&"), selectedCT
		}
	}

	if s, ok := sample.(string); ok {
		return s, selectedCT
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(sample); err != nil {
		return "", selectedCT
	}
	return strings.TrimSpace(buf.String()), selectedCT
}

func selectMediaType(content map[string]openAPIMediaType) string {
	for _, preferred := range []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data", "text/plain"} {
		for ct := range content {
			if strings.EqualFold(ct, preferred) || strings.HasPrefix(strings.ToLower(ct), preferred+";") {
				return ct
			}
		}
	}
	keys := make([]string, 0, len(content))
	for ct := range content {
		if strings.Contains(strings.ToLower(ct), "+json") {
			return ct
		}
		keys = append(keys, ct)
	}
	sort.Strings(keys)
	return keys[0]
}

func synthesizeSchemaSample(rawDoc map[string]interface{}, s *openAPISchema, depth int, visited map[string]bool) interface{} {
	if s == nil || depth > 5 {
		return nil
	}
	if s.Ref != "" {
		if visited[s.Ref] {
			return nil
		}
		visited[s.Ref] = true
		defer delete(visited, s.Ref)
	}
	s = resolveSchema(rawDoc, s, nil)
	if s == nil {
		return nil
	}

	if s.Example != nil {
		return normalizeYAMLValue(s.Example)
	}
	if s.Default != nil {
		return normalizeYAMLValue(s.Default)
	}
	if len(s.Enum) > 0 {
		return normalizeYAMLValue(s.Enum[0])
	}

	if len(s.AllOf) > 0 {
		merged := make(map[string]interface{})
		for _, sub := range s.AllOf {
			if obj, ok := synthesizeSchemaSample(rawDoc, sub, depth+1, visited).(map[string]interface{}); ok {
				for k, v := range obj {
					merged[k] = v
				}
			}
		}
		if len(merged) > 0 {
			return merged
		}
	}
	if len(s.OneOf) > 0 {
		return synthesizeSchemaSample(rawDoc, s.OneOf[0], depth+1, visited)
	}
	if len(s.AnyOf) > 0 {
		return synthesizeSchemaSample(rawDoc, s.AnyOf[0], depth+1, visited)
	}

	primaryType := s.Type.primary()
	if primaryType == "" && len(s.Properties) > 0 {
		primaryType = "object"
	}

	switch primaryType {
	case "object":
		obj := make(map[string]interface{}, len(s.Properties))
		propNames := make([]string, 0, len(s.Properties))
		for k := range s.Properties {
			propNames = append(propNames, k)
		}
		sort.Strings(propNames)
		for _, k := range propNames {
			propSample := synthesizeSchemaSample(rawDoc, s.Properties[k], depth+1, visited)
			if isSensitiveImporterJSONKey(k) {
				propSample = "{{" + toEnvVarName(k) + "}}"
			}
			obj[k] = propSample
		}
		return obj
	case "array":
		item := synthesizeSchemaSample(rawDoc, s.Items, depth+1, visited)
		if item == nil {
			return []interface{}{}
		}
		return []interface{}{item}
	case "integer":
		return 0
	case "number":
		return 0.0
	case "boolean":
		return false
	case "string":
		switch s.Format {
		case "email":
			return "user@example.com"
		case "uuid":
			return "00000000-0000-0000-0000-000000000000"
		case "date-time":
			return "2025-01-01T00:00:00Z"
		case "date":
			return "2025-01-01"
		case "uri", "url":
			return "https://example.com"
		default:
			return "string"
		}
	default:
		return "string"
	}
}

func resolveSchema(rawDoc map[string]interface{}, s *openAPISchema, visited map[string]bool) *openAPISchema {
	if s == nil {
		return nil
	}
	if s.Ref == "" {
		return s
	}
	if visited == nil {
		visited = make(map[string]bool)
	}
	if visited[s.Ref] {
		return s
	}
	visited[s.Ref] = true
	if resolved, ok := resolveRefStruct[openAPISchema](rawDoc, s.Ref, nil); ok {
		return resolveSchema(rawDoc, &resolved, visited)
	}
	return s
}

func resolveRefStruct[T any](rawDoc map[string]interface{}, ref string, visited map[string]bool) (T, bool) {
	var zero T
	if !strings.HasPrefix(ref, "#/") {
		return zero, false
	}
	if visited == nil {
		visited = make(map[string]bool)
	}
	if visited[ref] {
		return zero, false
	}
	visited[ref] = true

	node, ok := lookupJSONPointer(rawDoc, ref)
	if !ok {
		return zero, false
	}
	if m, isMap := node.(map[string]interface{}); isMap {
		if nestedRef, ok := m["$ref"].(string); ok && nestedRef != "" {
			return resolveRefStruct[T](rawDoc, nestedRef, visited)
		}
	}
	rawBytes, err := yaml.Marshal(node)
	if err != nil {
		return zero, false
	}
	var out T
	if err := yaml.Unmarshal(rawBytes, &out); err != nil {
		return zero, false
	}
	return out, true
}

func lookupJSONPointer(root interface{}, pointer string) (interface{}, bool) {
	parts := strings.Split(strings.TrimPrefix(pointer, "#/"), "/")
	cur := root
	for _, rawPart := range parts {
		part := strings.ReplaceAll(strings.ReplaceAll(rawPart, "~1", "/"), "~0", "~")
		switch node := cur.(type) {
		case map[string]interface{}:
			next, ok := node[part]
			if !ok {
				return nil, false
			}
			cur = next
		case []interface{}:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func detectOpenAPIStream(rawDoc map[string]interface{}, responses map[string]openAPIResponse, headers map[string]string) bool {
	for _, code := range []string{"200", "201", "default"} {
		resp, ok := responses[code]
		if !ok {
			continue
		}
		if resp.Ref != "" {
			if resolved, rOK := resolveRefStruct[openAPIResponse](rawDoc, resp.Ref, nil); rOK {
				resp = resolved
			}
		}
		for ct := range resp.Content {
			lct := strings.ToLower(ct)
			if strings.Contains(lct, "text/event-stream") || strings.Contains(lct, "application/x-ndjson") {
				if !hasHeaderCI(headers, "Accept") {
					config.SetHeaderCaseInsensitive(headers, "Accept", ct)
				}
				return true
			}
		}
	}
	if acc, ok := headers["Accept"]; ok && strings.Contains(strings.ToLower(acc), "text/event-stream") {
		return true
	}
	return false
}

func openAPIRequestName(nsPrefix, pathPattern, method string, op *openAPIOperation) string {
	var segments []string
	if strings.TrimSpace(nsPrefix) != "" {
		segments = append(segments, nsPrefix)
	}

	ns := ""
	if len(op.Tags) > 0 && strings.TrimSpace(op.Tags[0]) != "" {
		ns = op.Tags[0]
	} else {
		for _, seg := range strings.Split(strings.Trim(pathPattern, "/"), "/") {
			if seg != "" && !strings.HasPrefix(seg, "{") {
				ns = seg
				break
			}
		}
	}
	if ns != "" {
		segments = append(segments, ns)
	}

	opName := strings.TrimSpace(op.OperationID)
	if opName == "" {
		cleanedPath := strings.NewReplacer("{", "", "}", "", "/", "-").Replace(strings.Trim(pathPattern, "/"))
		if cleanedPath == "" {
			opName = method
		} else {
			opName = method + "-" + cleanedPath
		}
	} else {
		opName = strings.ReplaceAll(opName, ".", "/")
	}
	if ns != "" && strings.HasPrefix(strings.ToLower(opName), strings.ToLower(slugifySegment(ns))+"/") {
		// Avoid duplicating the tag namespace when operationId already carries the same prefix.
		segments = segments[:len(segments)-1]
	}
	segments = append(segments, opName)
	return joinNamespace(segments...)
}

func normalizeYAMLValue(v interface{}) interface{} {
	switch node := v.(type) {
	case map[interface{}]interface{}:
		out := make(map[string]interface{}, len(node))
		for k, val := range node {
			out[fmt.Sprint(k)] = normalizeYAMLValue(val)
		}
		return out
	case map[string]interface{}:
		out := make(map[string]interface{}, len(node))
		for k, val := range node {
			out[k] = normalizeYAMLValue(val)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(node))
		for i, item := range node {
			out[i] = normalizeYAMLValue(item)
		}
		return out
	default:
		return v
	}
}

func scalarToString(v interface{}) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func cloneAuthProfile(a *domain.AuthProfile) *domain.AuthProfile {
	if a == nil {
		return nil
	}
	cp := *a
	if a.Scopes != nil {
		cp.Scopes = append([]string(nil), a.Scopes...)
	}
	return &cp
}

func cloneTLSProfile(t *domain.TLSProfile) *domain.TLSProfile {
	if t == nil {
		return nil
	}
	cp := *t
	if t.CACertPEM != nil {
		cp.CACertPEM = append([]byte(nil), t.CACertPEM...)
	}
	return &cp
}
