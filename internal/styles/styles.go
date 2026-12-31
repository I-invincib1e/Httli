package styles

import (
	"io"
	"os"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"
)

// Styles holds all the color styles for terminal output
type Styles struct {
	Header  lipgloss.Style
	Method  lipgloss.Style
	Status  lipgloss.Style
	Success lipgloss.Style
	Warning lipgloss.Style
	Error   lipgloss.Style
	URL     lipgloss.Style
	Key     lipgloss.Style
	Value   lipgloss.Style
	Body    lipgloss.Style
}

// colorStyle creates a lipgloss style with the given color
func colorStyle(color string, bold bool, padding ...int) lipgloss.Style {
	s := lipgloss.NewStyle().Foreground(lipgloss.Color(color))
	if bold {
		s = s.Bold(true)
	}
	if len(padding) >= 2 {
		s = s.Padding(padding[0], padding[1])
	}
	return s
}

// IsTTY returns true if stdout is a terminal (not piped/redirected).
func IsTTY() bool {
	return IsWriterTTY(os.Stdout)
}

// IsWriterTTY reports whether w (or an unwrapped writer beneath it) targets a terminal.
func IsWriterTTY(w io.Writer) bool {
	for depth := 0; w != nil && depth < 16; depth++ {
		if ttyer, ok := w.(interface{ IsTTY() bool }); ok {
			return ttyer.IsTTY()
		}
		if fder, ok := w.(interface{ Fd() uintptr }); ok {
			fd := fder.Fd()
			return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
		}
		unwrapper, ok := w.(interface{ Unwrap() io.Writer })
		if !ok {
			break
		}
		w = unwrapper.Unwrap()
	}
	return false
}

// New creates and returns a new Styles instance tuned for os.Stdout.
func New() *Styles {
	return NewForWriter(os.Stdout)
}

// NewForWriter creates a Styles instance whose ANSI colors are enabled only when w targets a TTY.
func NewForWriter(w io.Writer) *Styles {
	if !IsWriterTTY(w) {
		// Return zero-value styles — lipgloss renders as plain text
		return &Styles{
			Header:  lipgloss.NewStyle(),
			Method:  lipgloss.NewStyle(),
			Status:  lipgloss.NewStyle(),
			Success: lipgloss.NewStyle(),
			Warning: lipgloss.NewStyle(),
			Error:   lipgloss.NewStyle(),
			URL:     lipgloss.NewStyle(),
			Key:     lipgloss.NewStyle(),
			Value:   lipgloss.NewStyle(),
			Body:    lipgloss.NewStyle(),
		}
	}

	return &Styles{
		Header:  colorStyle("205", true, 0, 1),
		Method:  colorStyle("86", true),
		Status:  colorStyle("39", true),
		Success: colorStyle("46", false),
		Warning: colorStyle("226", false),
		Error:   colorStyle("196", false),
		URL:     colorStyle("33", false),
		Key:     colorStyle("214", false),
		Value:   colorStyle("252", false),
		Body:    colorStyle("252", false, 0, 1),
	}
}

// StatusColor returns the appropriate color code for a given HTTP status code on os.Stdout.
func StatusColor(statusCode int) string {
	return StatusColorForWriter(statusCode, os.Stdout)
}

// StatusColorForWriter returns the appropriate color code when w targets a TTY, or "" otherwise.
func StatusColorForWriter(statusCode int, w io.Writer) string {
	if !IsWriterTTY(w) {
		return ""
	}
	if statusCode >= 200 && statusCode < 300 {
		return "46" // green
	} else if statusCode >= 300 && statusCode < 400 {
		return "226" // yellow
	}
	return "196" // red
}
