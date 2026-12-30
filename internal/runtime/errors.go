package runtime

import (
	"errors"
	"fmt"

	"github.com/I-invincib1e/httli/internal/domain"
)

// ExitError carries a structured CLI/command exit code so commands can return
// exit statuses without calling os.Exit directly.
type ExitError struct {
	Code int
	Err  error
}

// Error returns the wrapped error message, or a fallback status string when Err is nil.
func (e *ExitError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

// Unwrap returns the underlying error wrapped by ExitError.
func (e *ExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// NewExitError constructs an ExitError with the given exit code and optional underlying error.
func NewExitError(code int, err error) *ExitError {
	return &ExitError{
		Code: code,
		Err:  err,
	}
}

// ExitCode extracts the exit status code for err.
// It returns 0 when err is nil, the ExitError.Code when an *ExitError is present
// (defaulting to 1 if Code == 0 and Err != nil), and 1 for all other non-nil errors.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		if exitErr == nil {
			return 0
		}
		if exitErr.Code == 0 && exitErr.Err != nil {
			return 1
		}
		return exitErr.Code
	}
	return 1
}

// IsPolicyError reports whether err is or wraps a *domain.PolicyError.
func IsPolicyError(err error) bool {
	if err == nil {
		return false
	}
	var pe *domain.PolicyError
	return errors.As(err, &pe)
}
