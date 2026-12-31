package exporter

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/importer"
)

const postmanSchemaV21 = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"

type postmanExportDoc struct {
	Info     postmanExportInfo `json:"info"`
	Item     []postmanNode     `json:"item"`
	Variable []postmanVar      `json:"variable,omitempty"`
}

type postmanExportInfo struct {
	Name   string `json:"name"`
	Schema string `json:"schema"`
}

type postmanNode struct {
	Name        string                `json:"name"`
	Description string                `json:"description,omitempty"`
	Item        []postmanNode         `json:"item,omitempty"`
	Request     *postmanExportRequest `json:"request,omitempty"`
}

type postmanExportRequest struct {
	Method      string             `json:"method"`
	Header      []postmanKVItem    `json:"header,omitempty"`
	Auth        *postmanExportAuth `json:"auth,omitempty"`
	Body        *postmanExportBody `json:"body,omitempty"`
	URL         postmanExportURL   `json:"url"`
	Description string             `json:"description,omitempty"`
}

type postmanKVItem struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Type  string `json:"type,omitempty"`
}

type postmanExportAuth struct {
	Type   string          `json:"type"`
	Bearer []postmanKVItem `json:"bearer,omitempty"`
	Basic  []postmanKVItem `json:"basic,omitempty"`
}

type postmanExportBody struct {
	Mode       string              `json:"mode"`
	Raw        string              `json:"raw,omitempty"`
	URLEncoded []postmanKVItem     `json:"urlencoded,omitempty"`
	Options    *postmanBodyOptions `json:"options,omitempty"`
}

type postmanBodyOptions struct {
	Raw *postmanRawBodyOpts `json:"raw,omitempty"`
}

type postmanRawBodyOpts struct {
	Language string `json:"language"`
}

type postmanExportURL struct {
	Raw      string          `json:"raw"`
	Protocol string          `json:"protocol,omitempty"`
	Host     []string        `json:"host,omitempty"`
	Port     string          `json:"port,omitempty"`
	Path     []string        `json:"path,omitempty"`
	Query    []postmanKVItem `json:"query,omitempty"`
}

type postmanVar struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func exportPostman(title string, items []ExportItem) ([]byte, error) {
	doc := postmanExportDoc{
		Info: postmanExportInfo{
			Name:   title,
			Schema: postmanSchemaV21,
		},
		Item: make([]postmanNode, 0),
	}

	varSet := make(map[string]struct{})
	for _, it := range items {
		rd := it.Data
		for _, v := range importer.CollectPlaceholders(rd) {
			varSet[v] = struct{}{}
		}
		if it.ResolvedURL != "" {
			tmp := rd
			tmp.URL = it.ResolvedURL
			for _, v := range importer.CollectPlaceholders(tmp) {
				varSet[v] = struct{}{}
			}
		}

		req := buildPostmanRequest(it)
		insertPostmanItem(&doc.Item, strings.Split(it.Name, "/"), it.Data.Description, req)
	}

	if len(varSet) > 0 {
		keys := make([]string, 0, len(varSet))
		for k := range varSet {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			doc.Variable = append(doc.Variable, postmanVar{Key: k, Value: ""})
		}
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func buildPostmanRequest(it ExportItem) postmanExportRequest {
	rd := it.Data
	method := strings.ToUpper(strings.TrimSpace(rd.Method))
	if method == "" {
		method = "GET"
	}

	headerKeys := make([]string, 0, len(rd.Headers))
	for k := range rd.Headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)
	headers := make([]postmanKVItem, 0, len(headerKeys))
	for _, k := range headerKeys {
		headers = append(headers, postmanKVItem{Key: k, Value: rd.Headers[k]})
	}

	var pmAuth *postmanExportAuth
	if strings.TrimSpace(rd.BearerToken) != "" {
		pmAuth = &postmanExportAuth{
			Type: "bearer",
			Bearer: []postmanKVItem{
				{Key: "token", Value: strings.TrimSpace(rd.BearerToken), Type: "string"},
			},
		}
	} else if strings.TrimSpace(rd.BasicAuth) != "" {
		user, pass, _ := strings.Cut(strings.TrimSpace(rd.BasicAuth), ":")
		pmAuth = &postmanExportAuth{
			Type: "basic",
			Basic: []postmanKVItem{
				{Key: "username", Value: user, Type: "string"},
				{Key: "password", Value: pass, Type: "string"},
			},
		}
	}

	var pmBody *postmanExportBody
	if strings.TrimSpace(rd.Body) != "" {
		if config.IsFormBody(rd.Body, rd.Headers) {
			pairs := strings.Split(rd.Body, "&")
			encoded := make([]postmanKVItem, 0, len(pairs))
			for _, pair := range pairs {
				k, v, hasEq := strings.Cut(pair, "=")
				if !hasEq {
					continue
				}
				if dec, err := url.QueryUnescape(k); err == nil {
					k = dec
				}
				if dec, err := url.QueryUnescape(v); err == nil {
					v = dec
				}
				encoded = append(encoded, postmanKVItem{Key: k, Value: v, Type: "text"})
			}
			pmBody = &postmanExportBody{Mode: "urlencoded", URLEncoded: encoded}
		} else {
			pmBody = &postmanExportBody{Mode: "raw", Raw: rd.Body}
			if json.Valid([]byte(strings.TrimSpace(rd.Body))) {
				pmBody.Options = &postmanBodyOptions{
					Raw: &postmanRawBodyOpts{Language: "json"},
				}
			}
		}
	}

	return postmanExportRequest{
		Method:      method,
		Header:      headers,
		Auth:        pmAuth,
		Body:        pmBody,
		URL:         buildPostmanURLStruct(it.ResolvedURL),
		Description: rd.Description,
	}
}

func buildPostmanURLStruct(rawURL string) postmanExportURL {
	trimmed := strings.TrimSpace(rawURL)
	out := postmanExportURL{Raw: trimmed}
	if trimmed == "" {
		return out
	}

	noFrag := trimmed
	if hash := strings.IndexByte(noFrag, '#'); hash >= 0 {
		noFrag = noFrag[:hash]
	}
	baseAndPath, rawQuery, hasQuery := strings.Cut(noFrag, "?")
	if hasQuery && rawQuery != "" {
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
			out.Query = append(out.Query, postmanKVItem{Key: k, Value: v})
		}
	}

	work := baseAndPath
	if schemeIdx := strings.Index(work, "://"); schemeIdx >= 0 {
		out.Protocol = strings.ToLower(work[:schemeIdx])
		work = work[schemeIdx+3:]
		hostPort := work
		pathStr := ""
		if slash := strings.IndexByte(work, '/'); slash >= 0 {
			hostPort = work[:slash]
			pathStr = work[slash+1:]
		}
		host := hostPort
		if strings.HasPrefix(hostPort, "[") {
			if closeBracket := strings.IndexByte(hostPort, ']'); closeBracket >= 0 {
				host = hostPort[:closeBracket+1]
				if len(hostPort) > closeBracket+2 && hostPort[closeBracket+1] == ':' {
					out.Port = hostPort[closeBracket+2:]
				}
			}
		} else if colon := strings.LastIndexByte(hostPort, ':'); colon >= 0 && !strings.Contains(hostPort[colon:], "}}") {
			host = hostPort[:colon]
			out.Port = hostPort[colon+1:]
		}
		if host != "" {
			if strings.HasPrefix(host, "{{") && strings.HasSuffix(host, "}}") {
				out.Host = []string{host}
			} else {
				out.Host = strings.Split(host, ".")
			}
		}
		if pathStr != "" {
			out.Path = splitNonEmptyPathSegments(pathStr)
		}
		return out
	}

	// Templated root like {{BASE_URL}}/v1/users
	if strings.HasPrefix(work, "{{") {
		if closeIdx := strings.Index(work, "}}"); closeIdx >= 0 {
			hostVar := work[:closeIdx+2]
			out.Host = []string{hostVar}
			rest := strings.TrimLeft(work[closeIdx+2:], "/")
			if rest != "" {
				out.Path = splitNonEmptyPathSegments(rest)
			}
			return out
		}
	}

	out.Path = splitNonEmptyPathSegments(work)
	return out
}

func splitNonEmptyPathSegments(p string) []string {
	parts := strings.Split(p, "/")
	var segs []string
	for _, s := range parts {
		if s != "" {
			segs = append(segs, s)
		}
	}
	return segs
}

func insertPostmanItem(nodes *[]postmanNode, parts []string, desc string, req postmanExportRequest) {
	if len(parts) == 0 {
		return
	}
	if len(parts) == 1 {
		rCopy := req
		*nodes = append(*nodes, postmanNode{
			Name:        parts[0],
			Description: desc,
			Request:     &rCopy,
		})
		return
	}
	folderName := parts[0]
	for i := range *nodes {
		if (*nodes)[i].Request == nil && (*nodes)[i].Name == folderName {
			insertPostmanItem(&(*nodes)[i].Item, parts[1:], desc, req)
			return
		}
	}
	newFolder := postmanNode{
		Name: folderName,
		Item: make([]postmanNode, 0),
	}
	insertPostmanItem(&newFolder.Item, parts[1:], desc, req)
	*nodes = append(*nodes, newFolder)
}

var _ = domain.RequestData{}
