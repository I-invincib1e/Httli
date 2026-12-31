package history

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/workspace"
)

const maxHistory = 50

// Entry stores metadata about an executed request.
// Request headers, bodies, and auth credentials are intentionally not stored.
type Entry struct {
	Timestamp  string `json:"timestamp"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	Status     int    `json:"status"`
	DurationMs int64  `json:"duration_ms"`
}

// historyPath returns the isolated per-user private history.json path.
func historyPath() string {
	return storage.HistoryPath()
}

func decodeHistory(data []byte) ([]Entry, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var entries []Entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func loadHistory() ([]Entry, error) {
	data, err := workspace.ReadFileLocked(historyPath())
	if err != nil {
		return nil, nil // no history yet is fine
	}
	return decodeHistory(data)
}

func saveHistory(entries []Entry) error {
	path := historyPath()
	if err := storage.EnsureDir(path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return workspace.AtomicWriteFile(path, append(data, '\n'))
}

// Record appends a metadata-only entry to history (sliding window of maxHistory).
// If cfg.NoHistory is true, nothing is recorded.
func Record(cfg *config.Config, statusCode int, durationMs int64) {
	RecordWithScrubber(cfg, statusCode, durationMs, nil)
}

// RecordWithScrubber appends a metadata-only entry to history after sanitizing cfg.URL
// and applying scrubber (when non-nil) to scrub exact secret values from path segments or query params.
func RecordWithScrubber(cfg *config.Config, statusCode int, durationMs int64, scrubber domain.SecretScrubber) {
	if cfg == nil || cfg.NoHistory {
		return
	}
	path := historyPath()
	if err := storage.EnsureDir(path); err != nil {
		return
	}
	safeURL := config.SanitizeURL(cfg.URL)
	if scrubber != nil {
		safeURL = scrubber.ScrubString(safeURL)
	}
	entry := Entry{
		Timestamp:  time.Now().Format(time.RFC3339),
		Method:     cfg.Method,
		URL:        safeURL,
		Status:     statusCode,
		DurationMs: durationMs,
	}
	_ = workspace.UpdateFileLocked(path, func(existing []byte) ([]byte, error) {
		entries, _ := decodeHistory(existing)
		entries = append(entries, entry)
		if len(entries) > maxHistory {
			entries = entries[len(entries)-maxHistory:]
		}
		data, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	})
}

// ListWithFormat prints all history entries in the given format to stdout/stderr.
func ListWithFormat(format string) {
	ListTo(os.Stdout, os.Stderr, format)
}

// ListTo writes all history entries in the given format to w (errors to errW).
func ListTo(w, errW io.Writer, format string) {
	if w == nil {
		w = os.Stdout
	}
	if errW == nil {
		errW = os.Stderr
	}
	entries, err := loadHistory()
	if err != nil || len(entries) == 0 {
		if format == "json" {
			fmt.Fprintln(w, "[]")
		} else {
			fmt.Fprintln(w, "No request history found.")
		}
		return
	}

	if format == "json" {
		data, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			fmt.Fprintf(errW, "Error: %v\n", err)
			return
		}
		fmt.Fprintln(w, string(data))
		return
	}

	fmt.Fprintln(w, "Request History:")
	for i, e := range entries {
		statusIcon := "✓"
		if e.Status >= 400 {
			statusIcon = "✗"
		}
		durationStr := ""
		if e.DurationMs > 0 {
			durationStr = fmt.Sprintf(" (%dms)", e.DurationMs)
		}
		fmt.Fprintf(w, "  [%d] %s %s %s → %d%s  %s\n",
			i+1, statusIcon, e.Method, e.URL, e.Status, durationStr, e.Timestamp)
	}
}

// Get retrieves a single history entry by 1-based index without printing to stdout.
func Get(index int) (*Entry, error) {
	entries, err := loadHistory()
	if err != nil || len(entries) == 0 {
		return nil, fmt.Errorf("no request history found")
	}
	if index < 1 || index > len(entries) {
		return nil, fmt.Errorf("invalid history index %d (valid: 1-%d)", index, len(entries))
	}
	e := entries[index-1]
	return &e, nil
}

// Show prints details of a single history entry and returns it.
func Show(index int) (*Entry, error) {
	return ShowTo(os.Stdout, index)
}

// ShowTo writes details of a single history entry to w and returns it.
func ShowTo(w io.Writer, index int) (*Entry, error) {
	if w == nil {
		w = os.Stdout
	}
	e, err := Get(index)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(w, "History Entry #%d\n", index)
	fmt.Fprintf(w, "  Timestamp:  %s\n", e.Timestamp)
	fmt.Fprintf(w, "  Method:     %s\n", e.Method)
	fmt.Fprintf(w, "  URL:        %s\n", e.URL)
	fmt.Fprintf(w, "  Status:     %d\n", e.Status)
	if e.DurationMs > 0 {
		fmt.Fprintf(w, "  Duration:   %dms\n", e.DurationMs)
	}
	return e, nil
}

// Clear removes all history under the history file lock.
func Clear() error {
	path := historyPath()
	if path == "" {
		return fmt.Errorf("could not determine history path")
	}
	return workspace.WithExclusiveLock(path, func() error {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	})
}
