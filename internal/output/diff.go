package output

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/styles"
)

// DiffSide holds one side of a two-endpoint or two-environment comparison.
type DiffSide struct {
	Label      string
	Method     string
	URL        string
	StatusCode int
	StatusText string
	DurationMs int64
	TTFBMs     int64
	Headers    http.Header
	Body       []byte
}

// DiffSummary represents metadata for one side in JSON diff output.
type DiffSummary struct {
	Label      string `json:"label"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	Status     int    `json:"status"`
	StatusText string `json:"status_text"`
	DurationMs int64  `json:"duration_ms"`
	TTFBMs     int64  `json:"ttfb_ms"`
	Bytes      int    `json:"bytes"`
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
	Left           DiffSummary  `json:"left"`
	Right          DiffSummary  `json:"right"`
	Changes        []JSONChange `json:"changes,omitempty"`
	TextDiff       []string     `json:"text_diff,omitempty"`
}

// CompareResponses computes status, timing deltas, and JSON/text payload differences.
func CompareResponses(left, right DiffSide) DiffReport {
	rep := DiffReport{
		StatusEqual:    left.StatusCode == right.StatusCode,
		LatencyDeltaMs: right.DurationMs - left.DurationMs,
		TTFBDeltaMs:    right.TTFBMs - left.TTFBMs,
		Left: DiffSummary{
			Label:      left.Label,
			Method:     left.Method,
			URL:        config.MaskURLForDisplay(left.URL),
			Status:     left.StatusCode,
			StatusText: left.StatusText,
			DurationMs: left.DurationMs,
			TTFBMs:     left.TTFBMs,
			Bytes:      len(left.Body),
		},
		Right: DiffSummary{
			Label:      right.Label,
			Method:     right.Method,
			URL:        config.MaskURLForDisplay(right.URL),
			Status:     right.StatusCode,
			StatusText: right.StatusText,
			DurationMs: right.DurationMs,
			TTFBMs:     right.TTFBMs,
			Bytes:      len(right.Body),
		},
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

// DisplayDiff renders a DiffReport either as structured JSON or clean colorized terminal output.
func DisplayDiff(rep DiffReport, st *styles.Styles, jsonFormat bool) error {
	if jsonFormat {
		data, err := marshalPrettyJSON(rep)
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}

	fmt.Println()
	fmt.Printf("%s  %s %s %s\n\n", st.Header.Render("DIFF"), st.Value.Render(rep.Left.Label), st.Key.Render("->"), st.Value.Render(rep.Right.Label))
	fmt.Printf("  %-9s %s -> %s\n", st.Key.Render("Status:"), renderStatus(rep.Left.Status, rep.Left.StatusText), renderStatus(rep.Right.Status, rep.Right.StatusText))
	fmt.Printf("  %-9s %dms -> %dms (%+dms)\n", st.Key.Render("Time:"), rep.Left.DurationMs, rep.Right.DurationMs, rep.LatencyDeltaMs)
	fmt.Printf("  %-9s %dms -> %dms (%+dms)\n", st.Key.Render("TTFB:"), rep.Left.TTFBMs, rep.Right.TTFBMs, rep.TTFBDeltaMs)
	fmt.Println()

	if rep.BodyEqual {
		fmt.Println(st.Success.Render("  Bodies match (no differences)."))
		fmt.Println()
		return nil
	}

	if len(rep.Changes) > 0 {
		fmt.Printf("%s (%d):\n", st.Key.Render("JSON Changes"), len(rep.Changes))
		for _, ch := range rep.Changes {
			switch ch.Kind {
			case "added":
				fmt.Printf("  %s %s: %s\n", st.Success.Render("+"), st.Key.Render(ch.Path), formatDiffVal(ch.Right))
			case "removed":
				fmt.Printf("  %s %s: %s\n", st.Error.Render("-"), st.Key.Render(ch.Path), formatDiffVal(ch.Left))
			default:
				fmt.Printf("  %s %s: %s -> %s\n", st.Warning.Render("~"), st.Key.Render(ch.Path), formatDiffVal(ch.Left), formatDiffVal(ch.Right))
			}
		}
	} else if len(rep.TextDiff) > 0 {
		fmt.Println(st.Key.Render("Text Diff:"))
		for _, line := range rep.TextDiff {
			switch {
			case strings.HasPrefix(line, "- "):
				fmt.Println("  " + st.Error.Render(line))
			case strings.HasPrefix(line, "+ "):
				fmt.Println("  " + st.Success.Render(line))
			default:
				fmt.Println("  " + line)
			}
		}
	}
	fmt.Println()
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
