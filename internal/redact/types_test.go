package redact

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
)

func TestSecretString_RedactsFormattingAndSerialization(t *testing.T) {
	const rawSecret = "oidc_super_secret_987654"
	sec := NewSecretString(rawSecret)

	if sec.IsEmpty() || sec.Len() != len(rawSecret) {
		t.Fatalf("unexpected SecretString metadata: empty=%v len=%d", sec.IsEmpty(), sec.Len())
	}
	if sec.Expose() != rawSecret {
		t.Fatalf("Expose() mismatch: got %q", sec.Expose())
	}
	if !sec.Equal(NewSecretString(rawSecret)) || sec.Equal(NewSecretString("different")) {
		t.Fatalf("Equal() did not behave as expected")
	}

	checks := []struct {
		label string
		got   string
	}{
		{"fmt_v", fmt.Sprintf("%v", sec)},
		{"fmt_plus_v", fmt.Sprintf("%+v", sec)},
		{"fmt_sharp_v", fmt.Sprintf("%#v", sec)},
		{"struct_plus_v", fmt.Sprintf("%+v", struct{ Secret SecretString }{Secret: sec})},
	}
	for _, c := range checks {
		if strings.Contains(c.got, rawSecret) {
			t.Fatalf("%s leaked raw secret: %q", c.label, c.got)
		}
		if !strings.Contains(c.got, DefaultMask) {
			t.Fatalf("%s did not contain DefaultMask: %q", c.label, c.got)
		}
	}

	b, err := json.Marshal(struct {
		ClientSecret SecretString `json:"client_secret"`
	}{ClientSecret: sec})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(b), rawSecret) || !strings.Contains(string(b), DefaultMask) {
		t.Fatalf("json.Marshal leaked or omitted mask: %s", string(b))
	}

	tb, err := sec.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	if string(tb) != DefaultMask {
		t.Fatalf("MarshalText got %q want %q", string(tb), DefaultMask)
	}

	var decoded struct {
		ClientSecret SecretString `json:"client_secret"`
	}
	if err := json.Unmarshal([]byte(`{"client_secret":"decoded-sec"}`), &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded.ClientSecret.Expose() != "decoded-sec" {
		t.Fatalf("UnmarshalJSON failed: got %q", decoded.ClientSecret.Expose())
	}

	var empty SecretString
	if !empty.IsEmpty() || empty.String() != "" {
		t.Fatalf("expected empty SecretString to stringify cleanly, got %q", empty.String())
	}
}

func TestScrubbedWrappers_ScrubRunStreamAuditAndJSON(t *testing.T) {
	const secretVal = "sk_live_wrapper_test_999"
	scrubber := NewScrubber(nil, WithStaticSecrets(secretVal))

	runRes := &domain.RunResult{
		StatusCode: 200,
		Status:     "200 token=" + secretVal,
		Headers:    http.Header{"Authorization": {"Bearer " + secretVal}, "X-Trace": {"trace-" + secretVal}},
		Body:       []byte(`{"leaked":"` + secretVal + `"}`),
	}
	scrubbedRun := ScrubRunResult(runRes, scrubber)
	if strings.Contains(scrubbedRun.Value().Status, secretVal) {
		t.Fatalf("ScrubRunResult left secret in Status: %q", scrubbedRun.Value().Status)
	}
	if strings.Contains(string(scrubbedRun.Value().Body), secretVal) {
		t.Fatalf("ScrubRunResult left secret in Body: %s", string(scrubbedRun.Value().Body))
	}
	for k, vals := range scrubbedRun.Value().Headers {
		for _, v := range vals {
			if strings.Contains(v, secretVal) {
				t.Fatalf("ScrubRunResult left secret in header %s: %q", k, v)
			}
		}
	}

	chunk := domain.StreamChunk{
		Type:    "data",
		Event:   "msg-" + secretVal,
		ID:      "id-" + secretVal,
		Data:    []byte("chunk=" + secretVal),
		Err:     "err=" + secretVal,
		Summary: runRes,
	}
	scrubbedChunk := ScrubStreamChunk(chunk, scrubber).Value()
	if strings.Contains(scrubbedChunk.Event+scrubbedChunk.ID+scrubbedChunk.Err+string(scrubbedChunk.Data), secretVal) {
		t.Fatalf("ScrubStreamChunk left secret in chunk fields: %+v", scrubbedChunk)
	}
	if scrubbedChunk.Summary == nil || strings.Contains(string(scrubbedChunk.Summary.Body), secretVal) {
		t.Fatalf("ScrubStreamChunk did not scrub nested summary")
	}

	ev := domain.AuditEvent{
		Action:   "run." + secretVal,
		TargetID: "req-" + secretVal,
		Outcome:  "ok-" + secretVal,
		Summary:  map[string]string{"note": secretVal},
	}
	scrubbedEv := ScrubAuditEvent(ev, scrubber).Value()
	if strings.Contains(scrubbedEv.Action+scrubbedEv.TargetID+scrubbedEv.Outcome+scrubbedEv.Summary["note"], secretVal) {
		t.Fatalf("ScrubAuditEvent left secret in event: %+v", scrubbedEv)
	}

	mcpOut, err := ScrubMCPPayload(map[string]string{"nested": "val-" + secretVal}, scrubber)
	if err != nil {
		t.Fatalf("ScrubMCPPayload: %v", err)
	}
	rawJSON, err := json.Marshal(mcpOut)
	if err != nil {
		t.Fatalf("json.Marshal(mcpOut): %v", err)
	}
	if strings.Contains(string(rawJSON), secretVal) || !strings.Contains(string(rawJSON), DefaultMask) {
		t.Fatalf("ScrubMCPPayload output leaked secret: %s", string(rawJSON))
	}
}
