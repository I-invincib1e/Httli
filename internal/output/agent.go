package output

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var (
	htmlScriptRe = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	htmlStyleRe  = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	htmlCommRe   = regexp.MustCompile(`(?s)<!--.*?-->`)
	htmlTitleRe  = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	htmlH1Re     = regexp.MustCompile(`(?is)<h1\b[^>]*>(.*?)</h1>`)
	htmlTagRe    = regexp.MustCompile(`(?s)<[^>]+>`)
	wsCollapseRe = regexp.MustCompile(`\s+`)
)

// IsHTMLResponse reports whether headers/body represent an HTML payload.
func IsHTMLResponse(headers http.Header, body []byte) bool {
	ct := strings.ToLower(headers.Get("Content-Type"))
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml") {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(string(body)))
	return strings.HasPrefix(trimmed, "<!doctype html") || strings.HasPrefix(trimmed, "<html")
}

// ExtractHTMLDigest condenses noisy HTML pages (e.g. proxy/CDN error walls) into a concise summary.
func ExtractHTMLDigest(statusCode int, body []byte) string {
	raw := string(body)
	cleaned := htmlScriptRe.ReplaceAllString(raw, " ")
	cleaned = htmlStyleRe.ReplaceAllString(cleaned, " ")
	cleaned = htmlCommRe.ReplaceAllString(cleaned, " ")

	title := ""
	if m := htmlTitleRe.FindStringSubmatch(cleaned); len(m) > 1 {
		title = normalizeHTMLText(m[1])
	}
	if title == "" {
		if m := htmlH1Re.FindStringSubmatch(cleaned); len(m) > 1 {
			title = normalizeHTMLText(m[1])
		}
	}

	plain := normalizeHTMLText(htmlTagRe.ReplaceAllString(cleaned, " "))
	for title != "" && strings.HasPrefix(strings.ToLower(plain), strings.ToLower(title)) {
		plain = strings.TrimSpace(plain[len(title):])
	}
	plain = truncateUTF8(plain, 240)

	prefix := "[HTML]"
	if statusCode > 0 {
		if title != "" {
			prefix = fmt.Sprintf("[HTML %d: %s]", statusCode, title)
		} else {
			prefix = fmt.Sprintf("[HTML %d]", statusCode)
		}
	} else if title != "" {
		prefix = fmt.Sprintf("[HTML: %s]", title)
	}

	if plain != "" {
		return fmt.Sprintf("%s — %s (%s original)", prefix, plain, formatSize(len(body)))
	}
	return fmt.Sprintf("%s (%s original)", prefix, formatSize(len(body)))
}

func normalizeHTMLText(s string) string {
	return strings.TrimSpace(wsCollapseRe.ReplaceAllString(html.UnescapeString(s), " "))
}

// SummarizeShape produces a compact structural schema summary for JSON or fallback text payloads.
func SummarizeShape(headers http.Header, body []byte) string {
	if len(body) == 0 {
		return "(empty)"
	}
	var root interface{}
	if err := json.Unmarshal(body, &root); err == nil {
		return formatShapeNode(describeJSONShape(root, 0), 0)
	}
	if isBinaryResponse(headers, body) {
		ct := strings.TrimSpace(headers.Get("Content-Type"))
		if ct == "" {
			ct = "application/octet-stream"
		}
		return fmt.Sprintf("[binary %s, %s]", ct, formatSize(len(body)))
	}
	if IsHTMLResponse(headers, body) {
		return ExtractHTMLDigest(0, body)
	}
	s := string(body)
	lines := strings.Count(s, "\n") + 1
	return fmt.Sprintf("text (%s, %d lines)", formatSize(len(body)), lines)
}

type shapeNode struct {
	kind     string
	fields   map[string]shapeField
	elem     *shapeNode
	arrLen   int
	hasArr   bool
	variants []string
}

type shapeField struct {
	node     shapeNode
	optional bool
}

const maxShapeArraySample = 50
const maxShapeDepth = 6

func describeJSONShape(v interface{}, depth int) shapeNode {
	if depth >= maxShapeDepth {
		return shapeNode{kind: "..."}
	}
	switch val := v.(type) {
	case nil:
		return shapeNode{kind: "null"}
	case bool:
		return shapeNode{kind: "bool"}
	case float64:
		return shapeNode{kind: "number"}
	case string:
		return shapeNode{kind: "string"}
	case map[string]interface{}:
		if len(val) == 0 {
			return shapeNode{kind: "object"}
		}
		fields := make(map[string]shapeField, len(val))
		for k, child := range val {
			fields[k] = shapeField{node: describeJSONShape(child, depth+1)}
		}
		return shapeNode{kind: "object", fields: fields}
	case []interface{}:
		n := len(val)
		if n == 0 {
			return shapeNode{kind: "array", hasArr: true, arrLen: 0}
		}
		limit := n
		if limit > maxShapeArraySample {
			limit = maxShapeArraySample
		}
		merged := describeJSONShape(val[0], depth+1)
		for i := 1; i < limit; i++ {
			merged = mergeShapes(merged, describeJSONShape(val[i], depth+1))
		}
		return shapeNode{kind: "array", hasArr: true, arrLen: n, elem: &merged}
	default:
		return shapeNode{kind: fmt.Sprintf("%T", v)}
	}
}

func mergeShapes(a, b shapeNode) shapeNode {
	if a.kind == b.kind && a.kind == "object" {
		out := shapeNode{
			kind:   "object",
			fields: make(map[string]shapeField, len(a.fields)+len(b.fields)),
		}
		for k, fa := range a.fields {
			if fb, exists := b.fields[k]; exists {
				out.fields[k] = shapeField{
					node:     mergeShapes(fa.node, fb.node),
					optional: fa.optional || fb.optional,
				}
			} else {
				out.fields[k] = shapeField{node: fa.node, optional: true}
			}
		}
		for k, fb := range b.fields {
			if _, exists := out.fields[k]; !exists {
				out.fields[k] = shapeField{node: fb.node, optional: true}
			}
		}
		return out
	}
	if a.kind == b.kind && a.kind == "array" {
		if a.elem == nil {
			return b
		}
		if b.elem == nil {
			return a
		}
		mergedElem := mergeShapes(*a.elem, *b.elem)
		return shapeNode{kind: "array", elem: &mergedElem}
	}
	if a.kind == b.kind && len(a.variants) == 0 && len(b.variants) == 0 {
		return a
	}

	seen := make(map[string]bool)
	var variants []string
	collect := func(n shapeNode) {
		if len(n.variants) > 0 {
			for _, v := range n.variants {
				if !seen[v] {
					seen[v] = true
					variants = append(variants, v)
				}
			}
			return
		}
		label := formatShapeNode(n, 0)
		if !seen[label] {
			seen[label] = true
			variants = append(variants, label)
		}
	}
	collect(a)
	collect(b)
	sort.Strings(variants)
	return shapeNode{kind: "union", variants: variants}
}

func formatShapeNode(n shapeNode, indent int) string {
	if len(n.variants) > 0 {
		return strings.Join(n.variants, "|")
	}
	switch n.kind {
	case "object":
		if len(n.fields) == 0 {
			return "{}"
		}
		keys := make([]string, 0, len(n.fields))
		for k := range n.fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		inlineParts := make([]string, 0, len(keys))
		for _, k := range keys {
			f := n.fields[k]
			q := ""
			if f.optional {
				q = "?"
			}
			inlineParts = append(inlineParts, fmt.Sprintf("%s%s: %s", k, q, formatShapeNode(f.node, 0)))
		}
		inline := "{" + strings.Join(inlineParts, ", ") + "}"
		if !strings.Contains(inline, "\n") && len(inline) <= 100 {
			return inline
		}

		pad := strings.Repeat("  ", indent+1)
		closePad := strings.Repeat("  ", indent)
		var b strings.Builder
		b.WriteString("{\n")
		for i, k := range keys {
			f := n.fields[k]
			q := ""
			if f.optional {
				q = "?"
			}
			b.WriteString(pad)
			b.WriteString(k)
			b.WriteString(q)
			b.WriteString(": ")
			b.WriteString(formatShapeNode(f.node, indent+1))
			if i < len(keys)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(closePad)
		b.WriteByte('}')
		return b.String()
	case "array":
		if n.elem == nil {
			if n.hasArr {
				return fmt.Sprintf("[] (len=%d)", n.arrLen)
			}
			return "[]"
		}
		inner := formatShapeNode(*n.elem, indent)
		if n.hasArr {
			return fmt.Sprintf("[%s] (len=%d)", inner, n.arrLen)
		}
		return fmt.Sprintf("[%s]", inner)
	default:
		return n.kind
	}
}

// ApplyMaxBytes caps text cleanly on UTF-8 boundaries when maxBytes > 0.
func ApplyMaxBytes(s string, maxBytes int, originalBytes int) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	trimmed := truncateUTF8Bytes(s, maxBytes)
	notice := fmt.Sprintf("\n... [truncated: showing %d of %d bytes — use -o <file> to save full response]", len(trimmed), originalBytes)
	return trimmed + notice, true
}

func truncateUTF8(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	cut := truncateUTF8Bytes(s, maxLen)
	return strings.TrimRight(cut, " \t") + "..."
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
