package output

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/styles"
)

// DiffSide holds one side of a two-endpoint or two-environment comparison.
type DiffSide struct {
	Label         string
	Method        string
	URL           string
	StatusCode    int
	StatusText    string
	DurationMs    int64
	TTFBMs        int64
	Headers       http.Header
	Body          []byte
	StreamMode    string
	TTFEMs        *int64
	TTFTMs        *int64
	Events        int
	Termination   string
	Usage         *UsageStats
	ExtractedText string
	StreamEvents  []interface{}
}

// DiffSummary represents metadata for one side in JSON diff output.
type DiffSummary struct {
	Label       string      `json:"label"`
	Method      string      `json:"method"`
	URL         string      `json:"url"`
	Status      int         `json:"status"`
	StatusText  string      `json:"status_text"`
	DurationMs  int64       `json:"duration_ms"`
	TTFBMs      int64       `json:"ttfb_ms"`
	Bytes       int         `json:"bytes"`
	StreamMode  string      `json:"stream_mode,omitempty"`
	TTFEMs      *int64      `json:"ttfe_ms,omitempty"`
	TTFTMs      *int64      `json:"ttft_ms,omitempty"`
	Events      int         `json:"events,omitempty"`
	Termination string      `json:"termination,omitempty"`
	Usage       *UsageStats `json:"usage,omitempty"`
}

// JSONChange describes a structural difference between two JSON payloads.
type JSONChange struct {
	Path  string      `json:"path"`
	Kind  string      `json:"kind"` // added, removed, changed, type_mismatch
	Left  interface{} `json:"left,omitempty"`
	Right interface{} `json:"right,omitempty"`
}

// DiffReport contains full semantic comparison metrics and payload differences.
type DiffReport struct {
	Equal          bool         `json:"equal"`
	StatusEqual    bool         `json:"status_equal"`
	BodyEqual      bool         `json:"body_equal"`
	LatencyDeltaMs int64        `json:"latency_delta_ms"`
	TTFBDeltaMs    int64        `json:"ttfb_delta_ms"`
	TTFEDeltaMs    *int64       `json:"ttfe_delta_ms,omitempty"`
	TTFTDeltaMs    *int64       `json:"ttft_delta_ms,omitempty"`
	Left           DiffSummary  `json:"left"`
	Right          DiffSummary  `json:"right"`
	Changes        []JSONChange `json:"changes,omitempty"`
	TextDiff       []string     `json:"text_diff,omitempty"`
}

func buildDiffSummary(side DiffSide) DiffSummary {
	return DiffSummary{
		Label:       side.Label,
		Method:      side.Method,
		URL:         config.MaskURLForDisplay(side.URL),
		Status:      side.StatusCode,
		StatusText:  side.StatusText,
		DurationMs:  side.DurationMs,
		TTFBMs:      side.TTFBMs,
		Bytes:       len(side.Body),
		StreamMode:  side.StreamMode,
		TTFEMs:      side.TTFEMs,
		TTFTMs:      side.TTFTMs,
		Events:      side.Events,
		Termination: side.Termination,
		Usage:       side.Usage,
	}
}

// CompareResponses computes status, timing deltas, and JSON/text/stream payload differences.
func CompareResponses(left, right DiffSide) DiffReport {
	rep := DiffReport{
		StatusEqual:    left.StatusCode == right.StatusCode,
		LatencyDeltaMs: right.DurationMs - left.DurationMs,
		TTFBDeltaMs:    right.TTFBMs - left.TTFBMs,
		Left:           buildDiffSummary(left),
		Right:          buildDiffSummary(right),
	}
	if left.TTFEMs != nil && right.TTFEMs != nil {
		d := *right.TTFEMs - *left.TTFEMs
		rep.TTFEDeltaMs = &d
	}
	if left.TTFTMs != nil && right.TTFTMs != nil {
		d := *right.TTFTMs - *left.TTFTMs
		rep.TTFTDeltaMs = &d
	}

	if left.ExtractedText != "" || right.ExtractedText != "" {
		lText := strings.TrimSpace(left.ExtractedText)
		rText := strings.TrimSpace(right.ExtractedText)
		rep.BodyEqual = lText == rText && left.Termination == right.Termination
		if !rep.BodyEqual {
			rep.TextDiff = diffTextLines(lText, rText)
		}
		rep.Equal = rep.StatusEqual && rep.BodyEqual
		return rep
	}

	if len(left.StreamEvents) > 0 || len(right.StreamEvents) > 0 {
		lDoc := streamSideAsJSONDoc(left)
		rDoc := streamSideAsJSONDoc(right)
		diffJSONValues("", lDoc, rDoc, &rep.Changes)
		rep.BodyEqual = len(rep.Changes) == 0
		rep.Equal = rep.StatusEqual && rep.BodyEqual
		return rep
	}

	var lJSON, rJSON interface{}
	lOK := len(left.Body) > 0 && json.Unmarshal(left.Body, &lJSON) == nil
	rOK := len(right.Body) > 0 && json.Unmarshal(right.Body, &rJSON) == nil

	if lOK && rOK {
		diffJSONValues("", lJSON, rJSON, &rep.Changes)
		rep.BodyEqual = len(rep.Changes) == 0
	} else {
		lText := normalizeTextForDiff(left)
		rText := normalizeTextForDiff(right)
		rep.BodyEqual = lText == rText
		if !rep.BodyEqual {
			rep.TextDiff = diffTextLines(lText, rText)
		}
	}

	rep.Equal = rep.StatusEqual && rep.BodyEqual
	return rep
}

func streamSideAsJSONDoc(side DiffSide) map[string]interface{} {
	doc := map[string]interface{}{
		"events": side.StreamEvents,
	}
	if side.StreamMode != "" {
		doc["stream_mode"] = side.StreamMode
	}
	if side.Termination != "" {
		doc["termination"] = side.Termination
	}
	if side.Usage != nil {
		if raw, err := json.Marshal(side.Usage); err == nil {
			var u interface{}
			if json.Unmarshal(raw, &u) == nil {
				doc["usage"] = u
			}
		}
	}
	return doc
}

func normalizeTextForDiff(side DiffSide) string {
	if side.StatusCode >= 400 && IsHTMLResponse(side.Headers, side.Body) {
		return ExtractHTMLDigest(side.StatusCode, side.Body)
	}
	return strings.TrimSpace(string(side.Body))
}

func diffJSONValues(path string, l, r interface{}, changes *[]JSONChange) {
	loc := path
	if loc == "" {
		loc = "$"
	}
	if l == nil && r == nil {
		return
	}
	if l == nil || r == nil {
		*changes = append(*changes, JSONChange{Path: loc, Kind: "changed", Left: l, Right: r})
		return
	}

	switch lv := l.(type) {
	case map[string]interface{}:
		rv, ok := r.(map[string]interface{})
		if !ok {
			*changes = append(*changes, JSONChange{Path: loc, Kind: "type_mismatch", Left: l, Right: r})
			return
		}
		keySet := make(map[string]bool, len(lv)+len(rv))
		for k := range lv {
			keySet[k] = true
		}
		for k := range rv {
			keySet[k] = true
		}
		keys := make([]string, 0, len(keySet))
		for k := range keySet {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := path + "." + k
			lChild, lHas := lv[k]
			rChild, rHas := rv[k]
			switch {
			case !lHas:
				*changes = append(*changes, JSONChange{Path: childPath, Kind: "added", Right: rChild})
			case !rHas:
				*changes = append(*changes, JSONChange{Path: childPath, Kind: "removed", Left: lChild})
			default:
				diffJSONValues(childPath, lChild, rChild, changes)
			}
		}
	case []interface{}:
		rv, ok := r.([]interface{})
		if !ok {
			*changes = append(*changes, JSONChange{Path: loc, Kind: "type_mismatch", Left: l, Right: r})
			return
		}
		maxLen := len(lv)
		if len(rv) > maxLen {
			maxLen = len(rv)
		}
		for i := 0; i < maxLen; i++ {
			elemPath := fmt.Sprintf("%s[%d]", path, i)
			switch {
			case i >= len(lv):
				*changes = append(*changes, JSONChange{Path: elemPath, Kind: "added", Right: rv[i]})
			case i >= len(rv):
				*changes = append(*changes, JSONChange{Path: elemPath, Kind: "removed", Left: lv[i]})
			default:
				diffJSONValues(elemPath, lv[i], rv[i], changes)
			}
		}
	case float64:
		rv, ok := r.(float64)
		if !ok {
			*changes = append(*changes, JSONChange{Path: loc, Kind: "type_mismatch", Left: l, Right: r})
			return
		}
		if math.Abs(lv-rv) > 1e-9 {
			*changes = append(*changes, JSONChange{Path: loc, Kind: "changed", Left: lv, Right: rv})
		}
	case bool:
		rv, ok := r.(bool)
		if !ok {
			*changes = append(*changes, JSONChange{Path: loc, Kind: "type_mismatch", Left: l, Right: r})
			return
		}
		if lv != rv {
			*changes = append(*changes, JSONChange{Path: loc, Kind: "changed", Left: lv, Right: rv})
		}
	case string:
		rv, ok := r.(string)
		if !ok {
			*changes = append(*changes, JSONChange{Path: loc, Kind: "type_mismatch", Left: l, Right: r})
			return
		}
		if lv != rv {
			*changes = append(*changes, JSONChange{Path: loc, Kind: "changed", Left: lv, Right: rv})
		}
	}
}

func diffTextLines(left, right string) []string {
	lLines := strings.Split(strings.ReplaceAll(left, "\r\n", "\n"), "\n")
	rLines := strings.Split(strings.ReplaceAll(right, "\r\n", "\n"), "\n")
	maxLen := len(lLines)
	if len(rLines) > maxLen {
		maxLen = len(rLines)
	}
	var out []string
	for i := 0; i < maxLen; i++ {
		var lLine, rLine string
		hasL, hasR := i < len(lLines), i < len(rLines)
		if hasL {
			lLine = lLines[i]
		}
		if hasR {
			rLine = rLines[i]
		}
		if hasL && hasR && lLine == rLine {
			continue
		}
		if hasL && (!hasR || lLine != rLine) {
			out = append(out, "- "+lLine)
		}
		if hasR && (!hasL || lLine != rLine) {
			out = append(out, "+ "+rLine)
		}
	}
	return out
}

// DisplayDiff renders a DiffReport either as structured JSON or clean colorized terminal output to os.Stdout.
func DisplayDiff(rep DiffReport, st *styles.Styles, jsonFormat bool) error {
	return DisplayDiffTo(os.Stdout, rep, st, jsonFormat)
}

// DisplayDiffTo renders a DiffReport either as structured JSON or clean terminal output to w.
func DisplayDiffTo(w io.Writer, rep DiffReport, st *styles.Styles, jsonFormat bool) error {
	if w == nil {
		w = os.Stdout
	}
	if jsonFormat {
		data, err := marshalPrettyJSON(rep)
		if err != nil {
			return err
		}
		fmt.Fprintln(w, string(data))
		return nil
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s  %s %s %s\n\n", st.Header.Render("DIFF"), st.Value.Render(rep.Left.Label), st.Key.Render("->"), st.Value.Render(rep.Right.Label))
	fmt.Fprintf(w, "  %-9s %s -> %s\n", st.Key.Render("Status:"), renderStatusForWriter(w, rep.Left.Status, rep.Left.StatusText), renderStatusForWriter(w, rep.Right.Status, rep.Right.StatusText))
	fmt.Fprintf(w, "  %-9s %dms -> %dms (%+dms)\n", st.Key.Render("Time:"), rep.Left.DurationMs, rep.Right.DurationMs, rep.LatencyDeltaMs)
	fmt.Fprintf(w, "  %-9s %dms -> %dms (%+dms)\n", st.Key.Render("TTFB:"), rep.Left.TTFBMs, rep.Right.TTFBMs, rep.TTFBDeltaMs)
	if rep.Left.StreamMode != "" || rep.Right.StreamMode != "" {
		if rep.Left.TTFEMs != nil && rep.Right.TTFEMs != nil && rep.TTFEDeltaMs != nil {
			fmt.Fprintf(w, "  %-9s %dms -> %dms (%+dms)\n", st.Key.Render("TTFE:"), *rep.Left.TTFEMs, *rep.Right.TTFEMs, *rep.TTFEDeltaMs)
		}
		if rep.Left.TTFTMs != nil && rep.Right.TTFTMs != nil && rep.TTFTDeltaMs != nil {
			fmt.Fprintf(w, "  %-9s %dms -> %dms (%+dms)\n", st.Key.Render("TTFT:"), *rep.Left.TTFTMs, *rep.Right.TTFTMs, *rep.TTFTDeltaMs)
		}
		if rep.Left.Events > 0 || rep.Right.Events > 0 {
			fmt.Fprintf(w, "  %-9s %d (%s) -> %d (%s)\n", st.Key.Render("Events:"), rep.Left.Events, rep.Left.Termination, rep.Right.Events, rep.Right.Termination)
		}
		if rep.Left.Usage != nil || rep.Right.Usage != nil {
			fmt.Fprintf(w, "  %-9s %s -> %s\n", st.Key.Render("Usage:"), formatDiffUsage(rep.Left.Usage), formatDiffUsage(rep.Right.Usage))
		}
	}
	fmt.Fprintln(w)

	if rep.BodyEqual {
		fmt.Fprintln(w, st.Success.Render("  Bodies match (no differences)."))
		fmt.Fprintln(w)
		return nil
	}

	if len(rep.Changes) > 0 {
		fmt.Fprintf(w, "%s (%d):\n", st.Key.Render("JSON Changes"), len(rep.Changes))
		for _, ch := range rep.Changes {
			switch ch.Kind {
			case "added":
				fmt.Fprintf(w, "  %s %s: %s\n", st.Success.Render("+"), st.Key.Render(ch.Path), formatDiffVal(ch.Right))
			case "removed":
				fmt.Fprintf(w, "  %s %s: %s\n", st.Error.Render("-"), st.Key.Render(ch.Path), formatDiffVal(ch.Left))
			default:
				fmt.Fprintf(w, "  %s %s: %s -> %s\n", st.Warning.Render("~"), st.Key.Render(ch.Path), formatDiffVal(ch.Left), formatDiffVal(ch.Right))
			}
		}
	} else if len(rep.TextDiff) > 0 {
		fmt.Fprintln(w, st.Key.Render("Text Diff:"))
		for _, line := range rep.TextDiff {
			switch {
			case strings.HasPrefix(line, "- "):
				fmt.Fprintln(w, "  "+st.Error.Render(line))
			case strings.HasPrefix(line, "+ "):
				fmt.Fprintln(w, "  "+st.Success.Render(line))
			default:
				fmt.Fprintln(w, "  "+line)
			}
		}
	}
	fmt.Fprintln(w)
	return nil
}

func formatDiffVal(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	s := string(b)
	if len(s) > 120 {
		return truncateUTF8(s, 117)
	}
	return s
}

func formatDiffUsage(u *UsageStats) string {
	if u == nil {
		return "-"
	}
	var parts []string
	if u.HasInput {
		parts = append(parts, fmt.Sprintf("in:%d", u.InputTokens))
	}
	if u.HasOutput {
		parts = append(parts, fmt.Sprintf("out:%d", u.OutputTokens))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}
