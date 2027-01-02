package client

import "testing"

func TestObserveStreamSemantics(t *testing.T) {
	diag := &StreamDiagnostics{}
	observeStreamSemantics(diag, "", []byte(`{"choices":[{"delta":{"content":"hi"},"finish_reason":null}]}`))
	if diag.FinishReason != "" || diag.ErrorEvents != 0 {
		t.Fatalf("partial chunk: %+v", diag)
	}
	observeStreamSemantics(diag, "", []byte(`{"choices":[{"delta":{},"finish_reason":"length"}]}`))
	if diag.FinishReason != "length" {
		t.Fatalf("finish_reason = %q", diag.FinishReason)
	}
	observeStreamSemantics(diag, "", []byte(`{"error":{"message":"upstream overloaded","type":"server_error"}}`))
	if diag.ErrorEvents != 1 || diag.LastError != "upstream overloaded" {
		t.Fatalf("error frame: %+v", diag)
	}
	observeStreamSemantics(diag, "error", []byte(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`))
	if diag.ErrorEvents != 2 || diag.LastError != "Overloaded" {
		t.Fatalf("anthropic error: %+v", diag)
	}
	diag2 := &StreamDiagnostics{}
	observeStreamSemantics(diag2, "message_delta", []byte(`{"type":"message_delta","delta":{"stop_reason":"max_tokens"}}`))
	if diag2.FinishReason != "max_tokens" {
		t.Fatalf("stop_reason = %q", diag2.FinishReason)
	}
	observeStreamSemantics(diag2, "", []byte(`{"candidates":[{"finishReason":"MAX_TOKENS"}]}`))
	if diag2.FinishReason != "MAX_TOKENS" {
		t.Fatalf("gemini finishReason = %q", diag2.FinishReason)
	}
	observeStreamSemantics(diag2, "", []byte(`{"error":null,"choices":[{"finish_reason":"stop"}]}`))
	if diag2.ErrorEvents != 0 {
		t.Fatalf("null error counted: %+v", diag2)
	}
	diag3 := &StreamDiagnostics{}
	observeStreamSemantics(diag3, "", []byte(`{"type":"response.incomplete","response":{"incomplete_details":{"reason":"max_output_tokens"}}}`))
	if diag3.FinishReason != "max_output_tokens" {
		t.Fatalf("incomplete_details reason = %q", diag3.FinishReason)
	}
	for _, trunc := range []string{"length", "max_tokens", "max_output_tokens", "MAX_TOKENS"} {
		if !IsTruncatedFinishReason(trunc) {
			t.Errorf("expected IsTruncatedFinishReason(%q) = true", trunc)
		}
	}
	if IsTruncatedFinishReason("stop") || IsTruncatedFinishReason("end_turn") {
		t.Error("non-truncated reason reported truncated")
	}
}
