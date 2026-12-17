package cmd

import "testing"

func TestFormatVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"dev", "httli dev"},
		{"", "httli dev"},
		{"  ", "httli dev"},
		{"main", "httli main"},
		{"dev-abc123", "httli dev-abc123"},
		{"1.3.0", "httli v1.3.0"},
		{"v1.3.0", "httli v1.3.0"},
		{"V1.3.0", "httli v1.3.0"},
	}

	for _, tc := range cases {
		if got := formatVersion(tc.in); got != tc.want {
			t.Errorf("formatVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
