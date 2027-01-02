package output

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteJUnitReport(t *testing.T) {
	var buf bytes.Buffer
	err := WriteJUnitReport(&buf, "httli run-all", []JUnitCase{
		{Name: "auth/login", DurationMs: 120, StatusCode: 200},
		{Name: "billing/charge", DurationMs: 300, StatusCode: 500},
		{Name: "chat/stream", DurationMs: 50, StatusCode: 200, Error: "assertion failed: finish_reason\nwant stop"},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`tests="3"`, `failures="2"`, `name="auth/login"`,
		`message="HTTP 500"`, `message="assertion failed: finish_reason"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in:\n%s", want, out)
		}
	}
}
