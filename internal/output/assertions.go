package output

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
)

// ExtractCaptures resolves all --capture VAR=.path specs against resp.
func ExtractCaptures(resp *client.Response, specs []string) (map[string]string, error) {
	captured := make(map[string]string, len(specs))
	for _, spec := range specs {
		varName, expr, err := config.ParseCaptureSpec(spec)
		if err != nil {
			return nil, err
		}
		if expr == "status" {
			captured[varName] = strconv.Itoa(resp.StatusCode)
			continue
		}
		val, err := ExtractValue(resp.Body, expr)
		if err != nil {
			return nil, fmt.Errorf("capture %s: %w", varName, err)
		}
		if val == nil {
			return nil, fmt.Errorf("capture %s: %s resolved to null", varName, expr)
		}
		formatted, err := FormatExtractedValue(val)
		if err != nil {
			return nil, fmt.Errorf("capture %s: %w", varName, err)
		}
		captured[varName] = formatted
	}
	return captured, nil
}

// EvaluateAssertions checks all --assert expressions against resp, returning the first failure.
func EvaluateAssertions(resp *client.Response, exprs []string) error {
	return EvaluateAssertionsWithUsage(resp, nil, exprs)
}

// EvaluateAssertionsWithUsage checks all --assert expressions against resp and extracted UsageStats.
func EvaluateAssertionsWithUsage(resp *client.Response, usage *UsageStats, exprs []string) error {
	var failures []string
	for _, raw := range exprs {
		if err := evalSingleAssertion(resp, usage, raw); err != nil {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

func evalSingleAssertion(resp *client.Response, usage *UsageStats, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("empty assertion")
	}

	lhs := trimmed
	op := ""
	rhs := ""
	negated := false
	for _, candidate := range []string{">=", "<=", "!=", "==", "~=", ">", "<", "="} {
		if idx := strings.Index(trimmed, candidate); idx != -1 {
			lhs = strings.TrimSpace(trimmed[:idx])
			op = candidate
			rhs = strings.TrimSpace(trimmed[idx+len(candidate):])
			break
		}
	}
	if op == "" && strings.HasPrefix(lhs, "!") {
		negated = true
		lhs = strings.TrimSpace(lhs[1:])
	}

	rhs = stripOptionalQuotes(rhs)

	val, exists, err := resolveAssertValue(resp, usage, lhs)
	if err != nil {
		return fmt.Errorf("%s (%v)", raw, err)
	}

	if op == "" {
		if negated {
			if exists && isTruthy(val) {
				return fmt.Errorf("%s (expected false/empty, got %s)", raw, describeValue(val, exists))
			}
			return nil
		}
		if !exists || !isTruthy(val) {
			return fmt.Errorf("%s (expected non-empty truthy value, got %s)", raw, describeValue(val, exists))
		}
		return nil
	}

	// Missing keys satisfy ==null/=null only; all other assertions fail clearly.
	if !exists {
		if (op == "==" || op == "=") && strings.EqualFold(rhs, "null") {
			return nil
		}
		return fmt.Errorf("%s (target %s not found)", raw, lhs)
	}

	switch op {
	case "==", "=":
		if !valuesEqual(val, rhs) {
			return fmt.Errorf("%s (got %s)", raw, describeValue(val, true))
		}
	case "!=":
		if valuesEqual(val, rhs) {
			return fmt.Errorf("%s (got %s)", raw, describeValue(val, true))
		}
	case "~=":
		actual := valueToString(val)
		if !strings.Contains(actual, rhs) {
			return fmt.Errorf("%s (value %q does not contain %q)", raw, actual, rhs)
		}
	case ">", ">=", "<", "<=":
		leftNum, okL := toFloat(val)
		rightNum, errR := strconv.ParseFloat(rhs, 64)
		if !okL || errR != nil {
			return fmt.Errorf("%s (numeric comparison requires numbers, got %s vs %q)", raw, describeValue(val, true), rhs)
		}
		pass := false
		switch op {
		case ">":
			pass = leftNum > rightNum
		case ">=":
			pass = leftNum >= rightNum
		case "<":
			pass = leftNum < rightNum
		case "<=":
			pass = leftNum <= rightNum
		}
		if !pass {
			return fmt.Errorf("%s (got %g)", raw, leftNum)
		}
	}
	return nil
}

func resolveAssertValue(resp *client.Response, usage *UsageStats, target string) (interface{}, bool, error) {
	switch target {
	case "status":
		return float64(resp.StatusCode), true, nil
	case "duration_ms":
		return float64(resp.Duration.Milliseconds()), true, nil
	case "ttfb_ms":
		return float64(resp.TTFB.Milliseconds()), true, nil
	case "ttfe_ms":
		if !resp.HasTTFE {
			return nil, false, nil
		}
		return float64(resp.TTFE.Milliseconds()), true, nil
	case "ttft_ms":
		if !resp.HasTTFT {
			return nil, false, nil
		}
		return float64(resp.TTFT.Milliseconds()), true, nil
	case "connect_ms":
		if !resp.HasConnectTime && !resp.ReusedConn {
			return nil, false, nil
		}
		return float64(resp.ConnectTime.Milliseconds()), true, nil
	case "events":
		if !resp.Streamed {
			return nil, false, nil
		}
		return float64(resp.EventCount), true, nil
	case "empty_events":
		if resp.StreamDiag == nil {
			return nil, false, nil
		}
		return float64(resp.StreamDiag.EmptyEvents), true, nil
	case "invalid_events":
		if resp.StreamDiag == nil {
			return nil, false, nil
		}
		return float64(resp.StreamDiag.InvalidEvents), true, nil
	case "tokens":
		if resp.StreamDiag == nil {
			return nil, false, nil
		}
		return float64(resp.StreamDiag.TokenEvents), true, nil
	case "longest_stall_ms":
		if resp.StreamDiag == nil {
			return nil, false, nil
		}
		return float64(resp.StreamDiag.LongestStall.Milliseconds()), true, nil
	case "termination":
		if resp.StreamDiag == nil {
			return nil, false, nil
		}
		return resp.StreamDiag.Termination, true, nil
	case "error_events":
		if resp.StreamDiag == nil {
			return nil, false, nil
		}
		return float64(resp.StreamDiag.ErrorEvents), true, nil
	case "finish_reason", "stop_reason":
		if resp.StreamDiag == nil || resp.StreamDiag.FinishReason == "" {
			return nil, false, nil
		}
		return resp.StreamDiag.FinishReason, true, nil
	case "truncated":
		return resp.Truncated || (resp.StreamDiag != nil && client.IsTruncatedFinishReason(resp.StreamDiag.FinishReason)), true, nil
	case "cached_tokens":
		if usage == nil || !usage.HasCached {
			return nil, false, nil
		}
		return float64(usage.CachedTokens), true, nil
	case "reasoning_tokens":
		if usage == nil || !usage.HasReasoning {
			return nil, false, nil
		}
		return float64(usage.ReasoningTokens), true, nil
	case "input_tokens":
		if usage == nil || !usage.HasInput {
			return nil, false, nil
		}
		return float64(usage.InputTokens), true, nil
	case "output_tokens":
		if usage == nil || !usage.HasOutput {
			return nil, false, nil
		}
		return float64(usage.OutputTokens), true, nil
	default:
		if !strings.HasPrefix(target, ".") {
			return nil, false, fmt.Errorf("unknown assertion target %q", target)
		}
		if len(resp.Body) == 0 {
			return nil, false, nil
		}
		val, err := ExtractValue(resp.Body, target)
		if err != nil {
			return nil, false, nil //nolint:nilerr // unextractable value counts as not found
		}
		return val, true, nil
	}
}

func stripOptionalQuotes(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func isTruthy(v interface{}) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return strings.TrimSpace(x) != ""
	case float64:
		return x != 0
	case []interface{}:
		return len(x) > 0
	case map[string]interface{}:
		return len(x) > 0
	default:
		return true
	}
}

func toFloat(v interface{}) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func valuesEqual(val interface{}, rhs string) bool {
	if val == nil {
		return strings.EqualFold(rhs, "null")
	}
	if strings.EqualFold(rhs, "null") {
		return false
	}
	switch x := val.(type) {
	case bool:
		b, err := strconv.ParseBool(strings.ToLower(rhs))
		return err == nil && x == b
	case float64:
		f, err := strconv.ParseFloat(rhs, 64)
		return err == nil && math.Abs(x-f) < 1e-9
	case string:
		return x == rhs
	default:
		return valueToString(val) == rhs
	}
}

func valueToString(val interface{}) string {
	s, err := FormatExtractedValue(val)
	if err != nil {
		return fmt.Sprintf("%v", val)
	}
	return s
}

func describeValue(val interface{}, exists bool) string {
	if !exists {
		return "<missing>"
	}
	if val == nil {
		return "null"
	}
	if s, ok := val.(string); ok {
		return fmt.Sprintf("%q", s)
	}
	return valueToString(val)
}
