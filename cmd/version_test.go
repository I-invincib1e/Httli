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

func TestResolveVersion(t *testing.T) {
	cases := []struct {
		explicit  string
		buildInfo string
		want      string
	}{
		{"dev", "v1.3.2", "httli v1.3.2"},
		{"", "v1.3.3", "httli v1.3.3"},
		{"dev", "(devel)", "httli dev"},
		{"dev", "", "httli dev"},
		{"1.3.2", "v1.3.9", "httli v1.3.2"},
		{"v1.3.4", "", "httli v1.3.4"},
	}

	for _, tc := range cases {
		resolved := resolveVersion(tc.explicit, tc.buildInfo)
		if got := formatVersion(resolved); got != tc.want {
			t.Errorf("formatVersion(resolveVersion(%q, %q)) = %q, want %q", tc.explicit, tc.buildInfo, got, tc.want)
		}
	}
}
