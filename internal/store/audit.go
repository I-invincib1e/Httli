package store

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
)

const (
	auditFileMode = 0600
	auditDirMode  = 0700
	maxAuditLine  = 4 * 1024 * 1024
)

// AuditLogger persists immutable AuditEvent records to an append-only 0600 JSONL file.
type AuditLogger struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	scrubber domain.SecretScrubber
	closed   bool
}

// NewAuditLogger opens or creates an append-only 0600 JSONL audit log file.
func NewAuditLogger(path string) (*AuditLogger, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: audit log path is required", domain.ErrValidation)
	}
	if err := os.MkdirAll(filepath.Dir(path), auditDirMode); err != nil {
		return nil, fmt.Errorf("create audit log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, auditFileMode)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	// Tighten permissions if the file already existed with broader mode.
	_ = os.Chmod(path, auditFileMode)
	return &AuditLogger{
		path: path,
		file: f,
	}, nil
}

// SetScrubber attaches an optional SecretScrubber applied to audit metadata before writing.
func (l *AuditLogger) SetScrubber(scrubber domain.SecretScrubber) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.scrubber = scrubber
}

// Path returns the JSONL file path on disk.
func (l *AuditLogger) Path() string {
	return l.path
}

// Append writes a single immutable AuditEvent as one JSONL line and calls Sync() for durability.
func (l *AuditLogger) Append(ctx context.Context, ev domain.AuditEvent) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if strings.TrimSpace(ev.Action) == "" {
		return fmt.Errorf("%w: audit event action is required", domain.ErrValidation)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed || l.file == nil {
		return errors.New("audit logger is closed")
	}

	record := sanitizeAuditEvent(ev, l.scrubber)
	if record.ID == "" {
		id, err := newRandomHexID(16)
		if err != nil {
			return err
		}
		record.ID = "aud_" + id
	}
	if record.Timestamp.IsZero() {
		record.Timestamp = time.Now().UTC()
	}

	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}
	line = append(line, '\n')

	if _, err := l.file.Write(line); err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("sync audit log: %w", err)
	}
	return nil
}

// List reads persisted AuditEvent records filtered by workspaceID, ordered newest-first.
// When limit > 0, at most limit records are returned.
func (l *AuditLogger) List(ctx context.Context, workspaceID string, limit int) ([]domain.AuditEvent, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return []domain.AuditEvent{}, nil
		}
		return nil, fmt.Errorf("open audit log for read: %w", err)
	}
	defer f.Close()

	var matched []domain.AuditEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), maxAuditLine)
	for scanner.Scan() {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var ev domain.AuditEvent
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			return nil, fmt.Errorf("parse audit line: %w", err)
		}
		if workspaceID != "" && ev.WorkspaceID != workspaceID {
			continue
		}
		matched = append(matched, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan audit log: %w", err)
	}

	// Reverse to newest-first order.
	for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
		matched[i], matched[j] = matched[j], matched[i]
	}
	if limit > 0 && len(matched) > limit {
		matched = matched[:limit]
	}
	if matched == nil {
		matched = []domain.AuditEvent{}
	}
	return matched, nil
}

// Sync flushes buffered writes to stable storage.
func (l *AuditLogger) Sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.file == nil {
		return errors.New("audit logger is closed")
	}
	return l.file.Sync()
}

// Close flushes and closes the audit log file handle.
func (l *AuditLogger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.file != nil {
		_ = l.file.Sync()
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

func sanitizeAuditEvent(ev domain.AuditEvent, scrubber domain.SecretScrubber) domain.AuditEvent {
	out := ev
	if scrubber != nil {
		out.TargetID = scrubber.ScrubString(out.TargetID)
		out.Action = scrubber.ScrubString(out.Action)
		out.Outcome = scrubber.ScrubString(out.Outcome)
	}
	if ev.Summary != nil {
		copied := make(map[string]string, len(ev.Summary))
		for k, v := range ev.Summary {
			if scrubber != nil {
				v = scrubber.ScrubString(v)
			}
			copied[k] = v
		}
		out.Summary = copied
	}
	return out
}

func newRandomHexID(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
