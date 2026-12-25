package core

import (
	"errors"
	"fmt"
	"time"
)

// Kind classifies an error by what the caller can do about it.
type Kind string

const (
	Invalid         Kind = "invalid"         // the request is wrong; change it
	Unauthenticated Kind = "unauthenticated" // no valid credential
	Forbidden       Kind = "forbidden"       // known and visible, but not allowed
	NeedsSignIn     Kind = "needs_sign_in"   // allowed, but the person signed in too long ago for it
	MissingScope    Kind = "missing_scope"   // the policy allows it, the token does not
	NotFound        Kind = "not_found"       // not there, or not yours: the two are never told apart
	Conflict        Kind = "conflict"        // the thing changed in between, or a name is taken
	NeedsDecision   Kind = "needs_decision"  // a person has to confirm or approve first
	Limited         Kind = "limited"         // too many calls; try again after RetryAfter
	TooLarge        Kind = "too_large"
	Timeout         Kind = "timeout"
	Unavailable     Kind = "unavailable" // a part of Gatehouse is down; try again after RetryAfter
	Upstream        Kind = "upstream"    // a Git host or an internal API failed
	Internal        Kind = "internal"    // our fault; Message says nothing more
)

// Error is the only kind of error whose text may reach a client. Everything else is shown as "internal error" and logged.
type Error struct {
	Kind    Kind
	Message string // for the caller: no internal addresses, names or causes
	Field   string // the argument that is wrong, for Invalid

	Scopes     []string      // for MissingScope: everything the call needs at once
	RetryAfter time.Duration // for Limited and Unavailable
	Decision   *Pending      // for NeedsDecision

	Cause error // for the log only
}

// Pending describes a decision that a call waits for.
type Pending struct {
	ID   string
	Mode ConfirmMode
	URL  string // the page where the person decides
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Kind, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Kind, e.Message)
}

func (e *Error) Unwrap() error { return e.Cause }

// Errorf makes an error with a text for the caller.
func Errorf(kind Kind, format string, args ...any) *Error {
	return &Error{Kind: kind, Message: fmt.Sprintf(format, args...)}
}

// Because adds the cause, which only the log sees.
func (e *Error) Because(cause error) *Error {
	c := *e
	c.Cause = cause
	return &c
}

// Missing is the answer for everything that is not there or not visible to the caller. One text for both.
func Missing(what string) *Error { return &Error{Kind: NotFound, Message: what + " not found"} }

// Public returns what a client may see of err. Everything that is not an *Error becomes an Internal error.
func Public(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return &Error{Kind: Internal, Message: "internal error", Cause: err}
}

// Is reports whether err is an *Error of this kind.
func Is(err error, kind Kind) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == kind
}
