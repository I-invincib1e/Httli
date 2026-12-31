package importer

import (
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
)

func TestSanitizeRequestData_AWSSignatureAndConnectionHygiene(t *testing.T) {
	rd := domain.RequestData{
		Method: "POST",
		URL:    "https://s3.example.com/bucket?x-amz-signature=raw_sig_qs&aws_secret_access_key=raw_aws_qs&page=1",
		Headers: map[string]string{
			"X-Amz-Signature": "raw_sig_hdr",
			"Accept":          "application/json",
		},
		Body: `{"x-amz-signature":"raw_sig_json","aws_secret_access_key":"raw_aws_json","bucket":"media"}`,
	}

	placeholders, err := SanitizeRequestData(&rd)
	if err != nil {
		t.Fatalf("SanitizeRequestData: %v", err)
	}

	for _, leaked := range []string{"raw_sig_qs", "raw_aws_qs", "raw_sig_hdr", "raw_sig_json", "raw_aws_json"} {
		if strings.Contains(rd.URL, leaked) || strings.Contains(rd.Body, leaked) || strings.Contains(rd.Headers["X-Amz-Signature"], leaked) {
			t.Fatalf("sanitized request leaked %q: rd=%+v", leaked, rd)
		}
	}

	if !strings.Contains(rd.URL, "x-amz-signature={{X_AMZ_SIGNATURE}}") ||
		!strings.Contains(rd.URL, "aws_secret_access_key={{AWS_SECRET_ACCESS_KEY}}") {
		t.Fatalf("expected sanitized AWS query params, got URL=%q", rd.URL)
	}
	if rd.Headers["X-Amz-Signature"] != "{{X_AMZ_SIGNATURE}}" {
		t.Fatalf("expected sanitized X-Amz-Signature header, got %q", rd.Headers["X-Amz-Signature"])
	}
	if !strings.Contains(rd.Body, `"x-amz-signature":"{{X_AMZ_SIGNATURE}}"`) ||
		!strings.Contains(rd.Body, `"aws_secret_access_key":"{{AWS_SECRET_ACCESS_KEY}}"`) {
		t.Fatalf("expected sanitized AWS JSON body fields, got Body=%s", rd.Body)
	}
	if !strings.Contains(rd.Body, `"bucket":"media"`) {
		t.Fatalf("non-secret JSON field bucket should be preserved: %s", rd.Body)
	}
	if len(placeholders) < 2 {
		t.Fatalf("expected sanitized placeholders, got %v", placeholders)
	}

	// Verify ConnectionProfile hygiene strips literal proxy/base credentials and sensitive headers.
	cp := domain.ConnectionProfile{
		Name:     "s3",
		BaseURL:  "https://user:raw_base_pw@s3.example.com?api_key=raw_conn_key",
		ProxyURL: "http://proxyuser:raw_proxy_pw@proxy.internal:8080",
		Headers: map[string]string{
			"X-Amz-Signature": "raw_conn_sig",
		},
		Auth: &domain.AuthProfile{
			Type:     "bearer",
			TokenURL: "https://cid:raw_tok_pw@auth.example.com/token",
		},
	}
	SanitizeConnectionProfile(&cp)
	for _, leaked := range []string{"raw_base_pw", "raw_conn_key", "raw_proxy_pw", "raw_conn_sig", "raw_tok_pw"} {
		if strings.Contains(cp.BaseURL, leaked) ||
			strings.Contains(cp.ProxyURL, leaked) ||
			strings.Contains(cp.Headers["X-Amz-Signature"], leaked) ||
			strings.Contains(cp.Auth.TokenURL, leaked) {
			t.Fatalf("connection profile leaked %q: %+v", leaked, cp)
		}
	}
}
