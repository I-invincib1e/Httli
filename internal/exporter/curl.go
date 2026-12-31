package exporter

import (
	"fmt"
	"sort"
	"strings"
)

func exportCurl(title string, items []ExportItem) ([]byte, error) {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env sh\n")
	fmt.Fprintf(&b, "# Exported from Httli: %s\n", sanitizeCommentLine(title))
	b.WriteString("# Credentials stay referenced as {{VAR}} placeholders; substitute env values before executing.\n\n")

	for i, it := range items {
		rd := it.Data
		method := strings.ToUpper(strings.TrimSpace(rd.Method))
		if method == "" {
			method = "GET"
		}

		fmt.Fprintf(&b, "# [%d] %s", i+1, sanitizeCommentLine(it.Name))
		if desc := strings.TrimSpace(rd.Description); desc != "" {
			fmt.Fprintf(&b, " — %s", sanitizeCommentLine(desc))
		}
		b.WriteByte('\n')

		var parts []string
		parts = append(parts, "curl", "-X", shellSingleQuote(method))
		if rd.Stream {
			parts = append(parts, "-N")
		}
		if rd.FollowRedirects {
			parts = append(parts, "-L")
		}
		if rd.Insecure {
			parts = append(parts, "-k")
		}
		if cacert := strings.TrimSpace(rd.CACert); cacert != "" {
			parts = append(parts, "--cacert", shellSingleQuote(cacert))
		}
		if bearer := strings.TrimSpace(rd.BearerToken); bearer != "" && !hasExportHeaderCI(rd.Headers, "Authorization") {
			parts = append(parts, "-H", shellSingleQuote("Authorization: Bearer "+bearer))
		}
		if basic := strings.TrimSpace(rd.BasicAuth); basic != "" && !hasExportHeaderCI(rd.Headers, "Authorization") {
			parts = append(parts, "-u", shellSingleQuote(basic))
		}

		hdrKeys := make([]string, 0, len(rd.Headers))
		for k := range rd.Headers {
			hdrKeys = append(hdrKeys, k)
		}
		sort.Strings(hdrKeys)
		for _, k := range hdrKeys {
			parts = append(parts, "-H", shellSingleQuote(fmt.Sprintf("%s: %s", k, rd.Headers[k])))
		}

		if strings.TrimSpace(rd.Body) != "" {
			parts = append(parts, "--data-raw", shellSingleQuote(rd.Body))
		}
		target := it.ResolvedURL
		if target == "" {
			target = rd.URL
		}
		parts = append(parts, shellSingleQuote(target))

		b.WriteString(strings.Join(parts, " "))
		b.WriteString("\n\n")
	}

	return []byte(b.String()), nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitizeCommentLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
