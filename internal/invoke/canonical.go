package invoke

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
)

// Canonical encodes arguments so that equal ones have equal bytes: names sorted, no spaces, shortest form of every text and
// fraction (RFC 8785). Unlike RFC 8785 it keeps whole numbers exact, because 9007199254740993 and 9007199254740992 are two
// different records. Decisions of people and idempotency keys are bound to these bytes, and handlers decode them.
func Canonical(args map[string]any) (json.RawMessage, error) {
	if args == nil {
		args = map[string]any{}
	}
	b, err := jsonv2.Marshal(args)
	if err != nil {
		return nil, err
	}
	v := jsontext.Value(b)
	if err := v.Format(jsontext.ReorderRawObjects(true), jsontext.CanonicalizeRawFloats(true)); err != nil {
		return nil, err
	}
	return v, nil
}
