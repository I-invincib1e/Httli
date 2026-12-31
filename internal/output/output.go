package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/styles"
	"github.com/I-invincib1e/httli/internal/workspace"
	"github.com/charmbracelet/lipgloss"
)

// Sinks configures injected output writers and optional secret scrubbing for output rendering.
type Sinks struct {
	Stdout   io.Writer
	Stderr   io.Writer
	Scrubber domain.SecretScrubber
}

// DefaultSinks resolves OS stdout/stderr dynamically at write time with no extra scrubber.
func DefaultSinks() Sinks {
	return Sinks{}
}

func (s Sinks) out() io.Writer {
	w := s.Stdout
	if w == nil {
		w = os.Stdout
	}
	if s.Scrubber != nil {
		return s.Scrubber.WrapWriter(w)
	}
	return w
}

func (s Sinks) errOut() io.Writer {
	w := s.Stderr
	if w == nil {
		w = os.Stderr
	}
	if s.Scrubber != nil {
		return s.Scrubber.WrapWriter(w)
	}
	return w
}

// JSONResponse is the structured output for --format json
type JSONResponse struct {
	OK         bool                `json:"ok"`
	Status     int                 `json:"status"`
	StatusText string              `json:"status_text"`
	DurationMs int64               `json:"duration_ms"`
	TTFBMs     int64               `json:"ttfb_ms"`
	Headers    map[string][]string `json:"headers"`
	Body       interface{}         `json:"body"`
}

// DisplayRequest displays the request information with sensitive values masked.
func DisplayRequest(cfg *config.Config, st *styles.Styles) {
	DisplayRequestTo(DefaultSinks(), cfg, st)
}

// DisplayRequestTo displays the request information with sensitive values masked to sinks.
func DisplayRequestTo(sinks Sinks, cfg *config.Config, st *styles.Styles) {
	if cfg.Silent {
		return
	}
	// Suppress request display for JSON/raw/extract/quiet/status-only or focused --diag modes
	if cfg.Quiet || cfg.StatusOnly || cfg.Format == "json" || cfg.Raw || cfg.Extract != "" || (cfg.Diag && !cfg.Verbose) {
		return
	}

	w := sinks.out()
	fmt.Fprintln(w)
	fmt.Fprintln(w, st.Header.Render("REQUEST"))
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s %s\n", st.Method.Render(cfg.Method), st.URL.Render(config.MaskURLForDisplay(cfg.URL)))
	fmt.Fprintln(w)

	displayHeaders := make(map[string]string, len(cfg.Headers)+1)
	hasAuthHeader := false
	for k, v := range cfg.Headers {
		displayHeaders[k] = v
		if strings.EqualFold(k, "authorization") {
			hasAuthHeader = true
		}
	}
	if !hasAuthHeader {
		if cfg.BearerToken != "" {
			displayHeaders["Authorization"] = "Bearer " + cfg.BearerToken
		} else if cfg.BasicAuth != "" {
			displayHeaders["Authorization"] = "Basic " + cfg.BasicAuth
		}
	}

	if len(displayHeaders) > 0 {
		keys := make([]string, 0, len(displayHeaders))
		for k := range displayHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintln(w, st.Key.Render("Headers:"))
		for _, k := range keys {
			val := config.MaskHeaderValue(k, displayHeaders[k])
			if sinks.Scrubber != nil {
				val = sinks.Scrubber.ScrubString(val)
			}
			fmt.Fprintf(w, "  %s: %s\n", st.Key.Render(k), st.Value.Render(val))
		}
		fmt.Fprintln(w)
	}

	if cfg.Body != "" && (cfg.Verbose || cfg.DryRun) {
		fmt.Fprintln(w, st.Key.Render("Body:"))
		reqHeaders := make(http.Header, len(cfg.Headers))
		for k, v := range cfg.Headers {
			reqHeaders.Set(k, v)
		}
		if isBinaryResponse(reqHeaders, []byte(cfg.Body)) {
			fmt.Fprintf(w, "  [binary body omitted (%s)]\n", formatSize(len(cfg.Body)))
		} else {
			prettyBody := FormatJSON(config.MaskBodyForDisplay(cfg.Body, cfg.Headers))
			fmt.Fprintln(w, st.Body.Render(prettyBody))
		}
		fmt.Fprintln(w)
	}
}

// renderStatus renders status code with appropriate color
func renderStatus(statusCode int, statusText string) string {
	return renderStatusForWriter(os.Stdout, statusCode, statusText)
}

func renderStatusForWriter(w io.Writer, statusCode int, statusText string) string {
	color := styles.StatusColorForWriter(statusCode, w)
	if color == "" {
		return statusText // non-TTY: plain text
	}
	statusStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(color)).Bold(true)
	return statusStyle.Render(statusText)
}

// DisplayResponse decides which output mode to use based on config flags.
// --output is orthogonal: it always saves to file regardless of display mode.
func DisplayResponse(cfg *config.Config, resp *client.Response, st *styles.Styles) error {
	return DisplayResponseTo(DefaultSinks(), cfg, resp, st)
}

// DisplayResponseTo renders the HTTP response to sinks using atomic 0600 file writes for -o.
func DisplayResponseTo(sinks Sinks, cfg *config.Config, resp *client.Response, st *styles.Styles) error {
	// --output: always save body to file with 0600 perms, independent of display mode (including --silent)
	if cfg.OutputFile != "" {
		if _, statErr := os.Stat(filepath.Dir(cfg.OutputFile)); statErr != nil {
			return fmt.Errorf("error saving file: %w", statErr)
		}
		if err := workspace.WriteOutputFile(cfg.OutputFile, resp.Body); err != nil {
			return fmt.Errorf("error saving file: %w", err)
		}
		if !cfg.Silent && !cfg.Quiet && !cfg.StatusOnly && !cfg.Raw && cfg.Format != "json" && cfg.Extract == "" {
			fmt.Fprintf(sinks.out(), "%s %s\n", st.Success.Render("Response saved to:"), cfg.OutputFile)
		}
	}

	if cfg.Silent {
		return nil
	}

	w := sinks.out()
	errW := sinks.errOut()

	// --extract: print just the extracted value
	if cfg.Extract != "" {
		return displayExtractTo(w, cfg, resp)
	}

	// --format json: structured JSON output
	if cfg.Format == "json" {
		return displayResponseJSONTo(w, cfg, resp, sinks.Scrubber)
	}

	// --raw: raw body only
	if cfg.Raw {
		outStr := string(resp.Body)
		if cfg.MaxBytes > 0 && len(outStr) > cfg.MaxBytes {
			outStr, _ = ApplyMaxBytes(outStr, cfg.MaxBytes, len(resp.Body))
		}
		_, err := io.WriteString(w, outStr)
		return err
	}

	// --status-only: just the code
	if cfg.StatusOnly {
		fmt.Fprintf(w, "%s\n", renderStatusForWriter(w, resp.StatusCode, fmt.Sprintf("%d", resp.StatusCode)))
		return nil
	}

	// --quiet: just body (or shape / HTML error digest)
	if cfg.Quiet {
		if len(resp.Body) > 0 {
			if cfg.Shape {
				outStr, _ := ApplyMaxBytes(SummarizeShape(resp.Headers, resp.Body), cfg.MaxBytes, len(resp.Body))
				fmt.Fprintln(w, outStr)
			} else if resp.StatusCode >= 400 && IsHTMLResponse(resp.Headers, resp.Body) {
				outStr, _ := ApplyMaxBytes(ExtractHTMLDigest(resp.StatusCode, resp.Body), cfg.MaxBytes, len(resp.Body))
				fmt.Fprintln(w, outStr)
			} else if isBinaryResponse(resp.Headers, resp.Body) {
				fmt.Fprintf(errW, "[binary response omitted (%s) — use -o <file> to save or --raw to write bytes]\n", formatSize(len(resp.Body)))
			} else {
				outStr, _ := ApplyMaxBytes(FormatJSON(string(resp.Body)), cfg.MaxBytes, len(resp.Body))
				fmt.Fprintln(w, outStr)
			}
		}
		return nil
	}

	// Full pretty output
	fmt.Fprintln(w, st.Header.Render("RESPONSE"))
	fmt.Fprintln(w)
	// resp.Status is already "200 OK" — don't add StatusCode again
	fmt.Fprintf(w, "%s %s\n", renderStatusForWriter(w, resp.StatusCode, "Status:"), renderStatusForWriter(w, resp.StatusCode, resp.Status))
	fmt.Fprintf(w, "%s %s\n", st.Key.Render("Time:"), st.Value.Render(resp.Duration.String()))
	if cfg.Verbose {
		fmt.Fprintf(w, "%s %s\n", st.Key.Render("TTFB:"), st.Value.Render(resp.TTFB.String()))
	}
	fmt.Fprintf(w, "%s %s\n", st.Key.Render("Size:"), st.Value.Render(formatSize(len(resp.Body))))
	fmt.Fprintln(w)

	if len(resp.Headers) > 0 && cfg.Verbose {
		printMaskedHeadersTo(w, resp.Headers, st, sinks.Scrubber)
	}

	if len(resp.Body) > 0 {
		fmt.Fprintln(w, st.Key.Render("Body:"))
		switch {
		case cfg.Shape:
			outStr, _ := ApplyMaxBytes(SummarizeShape(resp.Headers, resp.Body), cfg.MaxBytes, len(resp.Body))
			fmt.Fprintln(w, st.Body.Render(outStr))
		case resp.StatusCode >= 400 && IsHTMLResponse(resp.Headers, resp.Body):
			outStr, _ := ApplyMaxBytes(ExtractHTMLDigest(resp.StatusCode, resp.Body), cfg.MaxBytes, len(resp.Body))
			fmt.Fprintln(w, st.Warning.Render(outStr))
		case isBinaryResponse(resp.Headers, resp.Body):
			ct := resp.Headers.Get("Content-Type")
			if ct == "" {
				ct = "application/octet-stream"
			}
			fmt.Fprintf(w, "  [binary response omitted (%s, %s) — use -o <file> to save or --raw to write bytes]\n", formatSize(len(resp.Body)), ct)
		default:
			formatted := FormatJSON(string(resp.Body))
			outStr, _ := ApplyMaxBytes(formatted, cfg.MaxBytes, len(resp.Body))
			fmt.Fprintln(w, st.Body.Render(outStr))
		}
	}
	fmt.Fprintln(w)

	return nil
}

func isBinaryResponse(headers http.Header, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	ct := strings.ToLower(headers.Get("Content-Type"))
	for _, prefix := range []string{"image/", "audio/", "video/", "font/"} {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}
	switch {
	case strings.Contains(ct, "application/octet-stream"),
		strings.Contains(ct, "application/pdf"),
		strings.Contains(ct, "application/zip"),
		strings.Contains(ct, "application/gzip"),
		strings.Contains(ct, "application/x-tar"),
		strings.Contains(ct, "application/wasm"):
		return true
	}
	sample := body
	if len(sample) > 512 {
		sample = sample[:512]
	}
	if bytes.IndexByte(sample, 0) != -1 || !utf8.Valid(body) {
		return true
	}
	return false
}

func marshalPrettyJSON(v interface{}) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\r\n"), nil
}

func maskResponseHeaders(h http.Header) map[string][]string {
	return maskResponseHeadersWithScrubber(h, nil)
}

func maskResponseHeadersWithScrubber(h http.Header, scrubber domain.SecretScrubber) map[string][]string {
	maskedHeaders := make(map[string][]string, len(h))
	for k, vals := range h {
		masked := make([]string, 0, len(vals))
		for _, item := range vals {
			v := config.MaskHeaderValue(k, item)
			if strings.EqualFold(strings.TrimSpace(k), "x-amz-signature") || strings.EqualFold(strings.TrimSpace(k), "x-amz-credential") {
				if v != "" {
					v = "REDACTED"
				}
			}
			if scrubber != nil {
				v = scrubber.ScrubString(v)
			}
			masked = append(masked, v)
		}
		maskedHeaders[k] = masked
	}
	return maskedHeaders
}

func printMaskedHeaders(h http.Header, st *styles.Styles) {
	printMaskedHeadersTo(os.Stdout, h, st, nil)
}

func printMaskedHeadersTo(w io.Writer, h http.Header, st *styles.Styles, scrubber domain.SecretScrubber) {
	masked := maskResponseHeadersWithScrubber(h, scrubber)
	keys := make([]string, 0, len(masked))
	for k := range masked {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintln(w, st.Key.Render("Headers:"))
	for _, k := range keys {
		fmt.Fprintf(w, "  %s: %s\n", st.Key.Render(k), st.Value.Render(strings.Join(masked[k], ", ")))
	}
	fmt.Fprintln(w)
}

// displayResponseJSON outputs a structured JSON representation of the response
func displayResponseJSON(cfg *config.Config, resp *client.Response) error {
	return displayResponseJSONTo(os.Stdout, cfg, resp, nil)
}

func displayResponseJSONTo(w io.Writer, cfg *config.Config, resp *client.Response, scrubber domain.SecretScrubber) error {
	headers := maskResponseHeadersWithScrubber(resp.Headers, scrubber)

	var bodyField interface{}
	switch {
	case cfg.Shape:
		bodyField = map[string]interface{}{
			"_shape":         true,
			"schema":         SummarizeShape(resp.Headers, resp.Body),
			"original_bytes": len(resp.Body),
		}
	case resp.StatusCode >= 400 && IsHTMLResponse(resp.Headers, resp.Body):
		bodyField = map[string]interface{}{
			"_html_digest":   true,
			"summary":        ExtractHTMLDigest(resp.StatusCode, resp.Body),
			"original_bytes": len(resp.Body),
		}
	default:
		var jsonObj interface{}
		if err := json.Unmarshal(resp.Body, &jsonObj); err == nil {
			bodyField = jsonObj
		} else {
			bodyField = string(resp.Body)
		}
	}

	out := JSONResponse{
		OK:         resp.StatusCode < 400,
		Status:     resp.StatusCode,
		StatusText: resp.Status,
		DurationMs: resp.Duration.Milliseconds(),
		TTFBMs:     resp.TTFB.Milliseconds(),
		Headers:    headers,
		Body:       bodyField,
	}

	data, err := marshalPrettyJSON(out)
	if err != nil {
		return fmt.Errorf("error marshalling JSON output: %w", err)
	}
	if cfg.MaxBytes > 0 && len(data) > cfg.MaxBytes {
		out.Body = map[string]interface{}{
			"_truncated":     true,
			"original_bytes": len(resp.Body),
			"preview":        "",
		}
		if baseBytes, bErr := marshalPrettyJSON(out); bErr == nil {
			budget := cfg.MaxBytes - len(baseBytes)
			if budget < 0 {
				out.Headers = map[string][]string{}
				if baseNoHdr, nbErr := marshalPrettyJSON(out); nbErr == nil {
					budget = cfg.MaxBytes - len(baseNoHdr)
				}
			}
			if budget > 8 {
				out.Body = map[string]interface{}{
					"_truncated":     true,
					"original_bytes": len(resp.Body),
					"preview":        truncateUTF8(string(resp.Body), budget),
				}
			}
			if compact, cErr := marshalPrettyJSON(out); cErr == nil {
				data = compact
			}
		}
	}
	fmt.Fprintln(w, string(data))
	return nil
}

// ExtractValue parses rawJSON and resolves expr using dot-notation path syntax.
func ExtractValue(rawJSON []byte, expr string) (interface{}, error) {
	var root interface{}
	if err := json.Unmarshal(rawJSON, &root); err != nil {
		return nil, fmt.Errorf("--extract requires JSON response body, got: %s", err)
	}
	path := strings.TrimPrefix(expr, ".")
	result, err := walkPath(root, path)
	if err != nil {
		return nil, fmt.Errorf("extract %q: %w", expr, err)
	}
	return result, nil
}

// FormatExtractedValue converts an extracted JSON value into a printable string.
func FormatExtractedValue(val interface{}) (string, error) {
	switch v := val.(type) {
	case string:
		return v, nil
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%d", int64(v)), nil
		}
		return fmt.Sprintf("%v", v), nil
	case bool:
		return fmt.Sprintf("%t", v), nil
	case nil:
		return "null", nil
	default:
		data, err := marshalPrettyJSON(v)
		if err != nil {
			return "", fmt.Errorf("error formatting extracted value: %w", err)
		}
		return string(data), nil
	}
}

// displayExtract extracts a value from JSON response body using dot notation
// Supports: .data.token, .items[0].id, .count
func displayExtract(cfg *config.Config, resp *client.Response) error {
	return displayExtractTo(os.Stdout, cfg, resp)
}

func displayExtractTo(w io.Writer, cfg *config.Config, resp *client.Response) error {
	result, err := ExtractValue(resp.Body, cfg.Extract)
	if err != nil {
		return err
	}
	formatted, err := FormatExtractedValue(result)
	if err != nil {
		return err
	}
	outStr, _ := ApplyMaxBytes(formatted, cfg.MaxBytes, len(formatted))
	fmt.Fprintln(w, outStr)
	return nil
}

// walkPath navigates a parsed JSON structure using dot notation with array index support
// Examples: "data.token", "items[0].id", "users[2].name"
func walkPath(obj interface{}, path string) (interface{}, error) {
	if path == "" {
		return obj, nil
	}

	segments := splitPath(path)
	current := obj

	for _, seg := range segments {
		// Check for array index: "items[0]"
		name, idx, hasIdx := parseSegment(seg)

		if name != "" {
			m, ok := current.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("expected object at %q, got %T", name, current)
			}
			val, exists := m[name]
			if !exists {
				return nil, fmt.Errorf("key %q not found", name)
			}
			current = val
		}

		if hasIdx {
			arr, ok := current.([]interface{})
			if !ok {
				return nil, fmt.Errorf("expected array at %q, got %T", seg, current)
			}
			if idx < 0 || idx >= len(arr) {
				return nil, fmt.Errorf("index %d out of range (length %d)", idx, len(arr))
			}
			current = arr[idx]
		}
	}

	return current, nil
}

// splitPath splits "data.items[0].id" into ["data", "items[0]", "id"]
func splitPath(path string) []string {
	var segments []string
	current := ""
	for i := 0; i < len(path); i++ {
		if path[i] == '.' {
			if current != "" {
				segments = append(segments, current)
				current = ""
			}
		} else {
			current += string(path[i])
		}
	}
	if current != "" {
		segments = append(segments, current)
	}
	return segments
}

// parseSegment parses "items[0]" → ("items", 0, true) or "data" → ("data", 0, false)
func parseSegment(seg string) (string, int, bool) {
	bracketStart := strings.Index(seg, "[")
	if bracketStart == -1 {
		return seg, 0, false
	}
	bracketEnd := strings.Index(seg, "]")
	if bracketEnd == -1 || bracketEnd <= bracketStart+1 {
		return seg, 0, false
	}

	name := seg[:bracketStart]
	idxStr := seg[bracketStart+1 : bracketEnd]
	idx, err := strconv.Atoi(idxStr)
	if err != nil {
		return seg, 0, false
	}
	return name, idx, true
}

// FormatJSON attempts to format a JSON string with indentation
func FormatJSON(jsonStr string) string {
	var jsonObj interface{}
	if err := json.Unmarshal([]byte(jsonStr), &jsonObj); err != nil {
		return jsonStr // Return as-is if not valid JSON
	}

	prettyJSON, err := marshalPrettyJSON(jsonObj)
	if err != nil {
		return jsonStr
	}

	return string(prettyJSON)
}

// formatSize returns a human-readable byte size string.
func formatSize(bytes int) string {
	switch {
	case bytes >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(bytes)/float64(1024*1024))
	case bytes >= 1024:
		return fmt.Sprintf("%.1f KB", float64(bytes)/float64(1024))
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}
