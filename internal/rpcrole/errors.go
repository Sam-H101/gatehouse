package rpcrole

import (
	"cmp"
	"context"
	"errors"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"example.com/gatehouse/internal/core"
)

// travels has the kinds of errors that one role may tell another, and the code of each for tools that know gRPC only. The kind itself is in the
// details of the status. The other kinds ask a person or an app to prove who they are or to decide something, and only the gateway may do that.
var travels = map[core.Kind]codes.Code{
	core.Invalid:     codes.InvalidArgument,
	core.Forbidden:   codes.PermissionDenied,
	core.NotFound:    codes.NotFound,
	core.Conflict:    codes.Aborted,
	core.Limited:     codes.ResourceExhausted,
	core.TooLarge:    codes.OutOfRange,
	core.Timeout:     codes.DeadlineExceeded,
	core.Unavailable: codes.Unavailable,
	core.Upstream:    codes.Unknown,
	core.Internal:    codes.Internal,
}

// busy marks an error that promises that no work was begun.
type busy struct{ err *core.Error }

func (b *busy) Error() string { return b.err.Error() }
func (b *busy) Unwrap() error { return b.err }

// Busy is what a handler returns when it has no place for the work and has not begun it. The caller may ask another replica, see Elsewhere.
func Busy(format string, args ...any) error {
	e := core.Errorf(core.Limited, format, args...)
	e.RetryAfter = time.Second
	return &busy{e}
}

// IsBusy reports whether err came from Busy, here or in the role that was called.
func IsBusy(err error) bool {
	var b *busy
	return errors.As(err, &b)
}

// toStatus makes the answer to a caller. Errors that are not a *core.Error say nothing about themselves.
func toStatus(err error) error {
	if err == nil {
		return nil
	}
	var e *core.Error
	switch {
	case errors.As(err, &e):
	case errors.Is(err, context.DeadlineExceeded):
		e = core.Errorf(core.Timeout, "it took too long")
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "cancelled")
	default:
		if s, ok := status.FromError(err); ok { // from gRPC itself, a broken stream for example
			return s.Err()
		}
		e = core.Public(err)
	}
	code, ok := travels[e.Kind]
	if !ok {
		e, code = core.Errorf(core.Internal, "internal error"), codes.Internal
	}
	details := map[string]any{"kind": string(e.Kind)}
	if e.Field != "" {
		details["field"] = text(e.Field)
	}
	if e.RetryAfter > 0 {
		details["retry_after_ms"] = float64(e.RetryAfter.Milliseconds())
	}
	if IsBusy(err) {
		details["not_begun"] = true
	}
	s := status.New(code, text(e.Message))
	d, err := structpb.NewStruct(details)
	if err != nil { // not with these types
		return s.Err()
	}
	full, err := s.WithDetails(d)
	if err != nil { // not with a code that is an error
		return s.Err()
	}
	return full.Err()
}

// text makes a text that gRPC can send. It drops all details of a status that has another one.
func text(s string) string { return strings.ToValidUTF8(s, "\ufffd") }

// fromStatus turns what a client got into a *core.Error, or into one that says IsBusy. role is for the texts about a connection.
func fromStatus(role string, err error) error {
	if err == nil {
		return nil
	}
	var known *core.Error
	if errors.As(err, &known) {
		return err
	}
	s, ok := status.FromError(err)
	if !ok {
		s = status.FromContextError(err)
	}
	for _, d := range s.Details() {
		if v, ok := d.(*structpb.Struct); ok {
			if e := fromDetails(s.Message(), v.GetFields()); e != nil {
				return e
			}
		}
	}
	// Without our details it comes from gRPC: the connection, a limit, the list of methods. Its text can have addresses.
	e := &core.Error{Kind: core.Internal, Message: "internal error", Cause: err}
	switch s.Code() {
	case codes.Unavailable, codes.Unimplemented: // the second: another version, while an update goes on
		e = &core.Error{Kind: core.Unavailable, Message: "the " + role + " cannot be reached at the moment, try again shortly", RetryAfter: 2 * time.Second, Cause: err}
	case codes.DeadlineExceeded:
		e = &core.Error{Kind: core.Timeout, Message: "the " + role + " did not answer in time", Cause: errors.Join(context.DeadlineExceeded, err)}
	case codes.Canceled:
		e = &core.Error{Kind: core.Timeout, Message: "the call was cancelled", Cause: errors.Join(context.Canceled, err)}
	case codes.ResourceExhausted:
		e = &core.Error{Kind: core.TooLarge, Message: "this is too large for one message", Cause: err}
	}
	return e
}

func fromDetails(message string, fields map[string]*structpb.Value) error {
	e := &core.Error{Kind: core.Kind(fields["kind"].GetStringValue()), Message: message, Field: fields["field"].GetStringValue()}
	if _, ok := travels[e.Kind]; !ok {
		return nil
	}
	e.Message = cmp.Or(e.Message, "it failed")
	if ms := fields["retry_after_ms"].GetNumberValue(); ms > 0 {
		e.RetryAfter = time.Duration(min(ms, 3_600_000)) * time.Millisecond
	}
	if fields["not_begun"].GetBoolValue() {
		return &busy{e}
	}
	return e
}

// result is the label of the metrics.
func result(err error) string {
	if err == nil {
		return "ok"
	}
	if IsBusy(err) {
		return "busy"
	}
	return string(core.Public(err).Kind)
}
