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
	"sync/atomic"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
)

const (
	auditFileMode       = 0600
	auditDirMode        = 0700
	maxAuditLine        = 4 * 1024 * 1024
	auditQueueCap       = 4096
	auditMaxBatch       = 128
	auditBufSize        = 64 * 1024
	auditSyncInterval   = 50 * time.Millisecond
	auditEnqueueTimeout = 500 * time.Millisecond
)

var (
	// ErrAuditClosed indicates an operation was attempted after AuditLogger.Close.
	ErrAuditClosed = errors.New("audit logger is closed")
	// ErrAuditBackpressure indicates the bounded audit queue remained full past the enqueue timeout.
	ErrAuditBackpressure = errors.New("audit logger queue full")
)

type auditReqKind int

const (
	auditReqEvent auditReqKind = iota
	auditReqFlush
	auditReqSync
)

type auditReq struct {
	kind     auditReqKind
	line     []byte
	needSync bool
	done     chan error
}

// AuditLogger persists immutable AuditEvent records to an append-only 0600 JSONL file
// using a single background writer with two-tier group-commit durability.
type AuditLogger struct {
	path string

	scrubberMu sync.RWMutex
	scrubber   domain.SecretScrubber

	stateMu    sync.RWMutex
	closed     bool
	queue      chan auditReq
	writerDone chan struct{}
	closeOnce  sync.Once
	closeErr   error

	file    *os.File
	dropped atomic.Int64
}

// NewAuditLogger opens or creates an append-only 0600 JSONL audit log file and starts its background writer.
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

	al := &AuditLogger{
		path:       path,
		file:       f,
		queue:      make(chan auditReq, auditQueueCap),
		writerDone: make(chan struct{}),
	}
	go al.writerLoop()
	return al, nil
}

// SetScrubber attaches an optional SecretScrubber applied to audit metadata before writing.
func (l *AuditLogger) SetScrubber(scrubber domain.SecretScrubber) {
	if l == nil {
		return
	}
	l.scrubberMu.Lock()
	l.scrubber = scrubber
	l.scrubberMu.Unlock()
}

func (l *AuditLogger) getScrubber() domain.SecretScrubber {
	l.scrubberMu.RLock()
	s := l.scrubber
	l.scrubberMu.RUnlock()
	return s
}

// Path returns the JSONL file path on disk.
func (l *AuditLogger) Path() string {
	return l.path
}

// DroppedCount returns the number of audit events dropped due to queue backpressure.
func (l *AuditLogger) DroppedCount() int64 {
	if l == nil {
		return 0
	}
	return l.dropped.Load()
}

// Append writes an immutable AuditEvent as one JSONL line.
// Critical security actions (auth.*, token.*, secret.*, user.*, workspace.*, membership.*, vault.*)
// wait for group-commit fsync durability; routine events flush asynchronously in coalesced batches.
func (l *AuditLogger) Append(ctx context.Context, ev domain.AuditEvent) error {
	return l.appendEvent(ctx, ev, false)
}

// AppendSync writes an immutable AuditEvent and waits for group-commit fsync durability regardless of action type.
func (l *AuditLogger) AppendSync(ctx context.Context, ev domain.AuditEvent) error {
	return l.appendEvent(ctx, ev, true)
}

func (l *AuditLogger) appendEvent(ctx context.Context, ev domain.AuditEvent, forceSync bool) error {
	if l == nil {
		return ErrAuditClosed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if strings.TrimSpace(ev.Action) == "" {
		return fmt.Errorf("%w: audit event action is required", domain.ErrValidation)
	}

	record := sanitizeAuditEvent(ev, l.getScrubber())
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

	needSync := forceSync || isCriticalAuditAction(record.Action)
	var done chan error
	if needSync {
		done = make(chan error, 1)
	}

	req := auditReq{
		kind:     auditReqEvent,
		line:     line,
		needSync: needSync,
		done:     done,
	}
	if err := l.enqueue(ctx, req); err != nil {
		return err
	}
	if done == nil {
		return nil
	}
	return waitDone(ctx, done)
}

// List flushes any pending buffered writes via a lightweight barrier, then reads AuditEvent records
// filtered by workspaceID in newest-first order without blocking concurrent enqueues during file scan.
func (l *AuditLogger) List(ctx context.Context, workspaceID string, limit int) ([]domain.AuditEvent, error) {
	if l == nil {
		return []domain.AuditEvent{}, nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	// Ensure all previously queued events are flushed through bufio to the OS before reading.
	done := make(chan error, 1)
	err := l.enqueue(ctx, auditReq{
		kind: auditReqFlush,
		done: done,
	})
	if err == nil {
		if wErr := waitDone(ctx, done); wErr != nil {
			return nil, wErr
		}
	} else if !errors.Is(err, ErrAuditClosed) {
		return nil, err
	} else {
		// Wait until Close finishes draining and flushing if logger is closing/closed.
		<-l.writerDone
	}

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

// Sync issues a durability barrier that flushes and fsyncs all previously queued events.
func (l *AuditLogger) Sync(ctx context.Context) error {
	if l == nil {
		return ErrAuditClosed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	done := make(chan error, 1)
	if err := l.enqueue(ctx, auditReq{
		kind:     auditReqSync,
		needSync: true,
		done:     done,
	}); err != nil {
		return err
	}
	return waitDone(ctx, done)
}

// Close idempotently drains all queued audit events, flushes and fsyncs to disk, and closes the file handle.
func (l *AuditLogger) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		l.stateMu.Lock()
		l.closed = true
		close(l.queue)
		l.stateMu.Unlock()
		<-l.writerDone
	})
	return l.closeErr
}

func (l *AuditLogger) enqueue(ctx context.Context, req auditReq) error {
	l.stateMu.RLock()
	if l.closed {
		l.stateMu.RUnlock()
		return ErrAuditClosed
	}

	select {
	case l.queue <- req:
		l.stateMu.RUnlock()
		return nil
	default:
	}

	timer := time.NewTimer(auditEnqueueTimeout)
	defer timer.Stop()

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}

	select {
	case l.queue <- req:
		l.stateMu.RUnlock()
		return nil
	case <-ctxDone:
		l.stateMu.RUnlock()
		return ctx.Err()
	case <-timer.C:
		l.stateMu.RUnlock()
		if req.kind == auditReqEvent {
			l.dropped.Add(1)
		}
		return ErrAuditBackpressure
	}
}

func waitDone(ctx context.Context, done <-chan error) error {
	if ctx == nil {
		return <-done
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *AuditLogger) writerLoop() {
	defer close(l.writerDone)

	bw := bufio.NewWriterSize(l.file, auditBufSize)
	ticker := time.NewTicker(auditSyncInterval)
	defer ticker.Stop()

	dirtyEvents := 0
	batch := make([]auditReq, 0, auditMaxBatch)

	for {
		select {
		case req, ok := <-l.queue:
			if !ok {
				l.closeErr = l.shutdownWriter(bw, dirtyEvents)
				return
			}
			batch = append(batch[:0], req)
			queueClosed := false
			for len(batch) < auditMaxBatch {
				select {
				case next, ok := <-l.queue:
					if !ok {
						queueClosed = true
						break
					}
					batch = append(batch, next)
				default:
					goto processBatch
				}
				if queueClosed {
					break
				}
			}

		processBatch:
			dirtyEvents = l.processBatch(bw, batch, dirtyEvents)
			if queueClosed {
				l.closeErr = l.shutdownWriter(bw, dirtyEvents)
				return
			}

		case <-ticker.C:
			if dirtyEvents > 0 {
				if err := bw.Flush(); err == nil {
					if sErr := l.file.Sync(); sErr == nil {
						dirtyEvents = 0
					}
				}
			}
		}
	}
}

func (l *AuditLogger) processBatch(bw *bufio.Writer, batch []auditReq, dirtyEvents int) int {
	var firstWriteErr error
	var batchNeedSync bool
	var flushWaiters []chan error
	var syncWaiters []chan error

	for _, item := range batch {
		switch item.kind {
		case auditReqEvent:
			if _, err := bw.Write(item.line); err != nil && firstWriteErr == nil {
				firstWriteErr = fmt.Errorf("write audit event: %w", err)
			} else if err == nil {
				dirtyEvents++
			}
			if item.needSync {
				batchNeedSync = true
				if item.done != nil {
					syncWaiters = append(syncWaiters, item.done)
				}
			}
		case auditReqFlush:
			if item.done != nil {
				flushWaiters = append(flushWaiters, item.done)
			}
		case auditReqSync:
			batchNeedSync = true
			if item.done != nil {
				syncWaiters = append(syncWaiters, item.done)
			}
		}
	}

	flushErr := firstWriteErr
	if err := bw.Flush(); err != nil && flushErr == nil {
		flushErr = fmt.Errorf("flush audit log: %w", err)
	}
	for _, w := range flushWaiters {
		w <- flushErr
	}

	if batchNeedSync || dirtyEvents >= auditMaxBatch {
		syncErr := flushErr
		if syncErr == nil {
			if err := l.file.Sync(); err != nil {
				syncErr = fmt.Errorf("sync audit log: %w", err)
			} else {
				dirtyEvents = 0
			}
		}
		for _, w := range syncWaiters {
			w <- syncErr
		}
	}
	return dirtyEvents
}

func (l *AuditLogger) shutdownWriter(bw *bufio.Writer, dirtyEvents int) error {
	var firstErr error
	if err := bw.Flush(); err != nil {
		firstErr = err
	}
	if l.file != nil {
		if dirtyEvents > 0 {
			if err := l.file.Sync(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if err := l.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		l.file = nil
	}
	return firstErr
}

func isCriticalAuditAction(action string) bool {
	lower := strings.ToLower(strings.TrimSpace(action))
	for _, prefix := range []string{
		"auth.",
		"token.",
		"secret.",
		"user.",
		"workspace.",
		"membership.",
		"vault.",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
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
