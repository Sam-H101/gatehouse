package worker

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.starlark.net/starlark"
)

const (
	maxDepth  = 64
	maxDigits = 4096 // bits of a whole number: writing a longer one takes too long
	bytesName = "$bytes"
)

var errTooLarge = errors.New("the value is too large")

// encode turns a value into JSON of at most budget bytes. json.encode of Starlark cannot be used for this: a list that has itself twice, forty
// levels deep, is short in memory and a terabyte in JSON. Bytes, which JSON does not know, become {"$bytes": "base64"}.
func encode(v starlark.Value, budget int) (jsontext.Value, error) {
	e := &encoder{budget: budget}
	if err := e.value(v, 0); err != nil {
		return nil, err
	}
	if e.b.Len() > budget {
		return nil, errTooLarge
	}
	return e.b.Bytes(), nil
}

type encoder struct {
	b      bytes.Buffer
	budget int
}

func (e *encoder) value(v starlark.Value, depth int) error {
	switch {
	case depth > maxDepth:
		return fmt.Errorf("the value is nested deeper than %d levels", maxDepth)
	case e.b.Len() > e.budget:
		return errTooLarge
	}
	switch v := v.(type) {
	case nil, starlark.NoneType:
		e.b.WriteString("null")
	case starlark.Bool:
		e.b.WriteString(strconv.FormatBool(bool(v)))
	case starlark.Int:
		if v.BigInt().BitLen() > maxDigits {
			return errors.New("a number is too large")
		}
		e.b.WriteString(v.String())
	case starlark.Float:
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return errors.New("a number is not finite")
		}
		e.b.WriteString(v.String())
	case starlark.String:
		return e.text(string(v))
	case starlark.Bytes:
		if base64.StdEncoding.EncodedLen(len(v)) > e.budget {
			return errTooLarge
		}
		fmt.Fprintf(&e.b, `{%q:%q}`, bytesName, base64.StdEncoding.EncodeToString([]byte(v)))
	case *starlark.List:
		return e.list(v, depth)
	case starlark.Tuple:
		return e.list(v, depth)
	case *starlark.Dict:
		return e.dict(v, depth)
	default:
		return fmt.Errorf("a %s cannot leave the program", v.Type())
	}
	return nil
}

func (e *encoder) text(s string) error {
	if len(s) > e.budget {
		return errTooLarge
	}
	if !utf8.ValidString(s) {
		return errors.New("a text is not valid UTF-8, use bytes for it")
	}
	b, err := jsontext.AppendQuote(nil, s)
	e.b.Write(b)
	return err
}

func (e *encoder) list(v starlark.Iterable, depth int) error {
	e.b.WriteByte('[')
	it := v.Iterate()
	defer it.Done()
	var x starlark.Value
	for i := 0; it.Next(&x); i++ {
		if i > 0 {
			e.b.WriteByte(',')
		}
		if err := e.value(x, depth+1); err != nil {
			return err
		}
	}
	e.b.WriteByte(']')
	return nil
}

func (e *encoder) dict(v *starlark.Dict, depth int) error {
	e.b.WriteByte('{')
	for i, item := range v.Items() {
		name, ok := item[0].(starlark.String)
		if !ok {
			return fmt.Errorf("the key of a dictionary is a %s and must be a string", item[0].Type())
		}
		if i > 0 {
			e.b.WriteByte(',')
		}
		if err := e.text(string(name)); err != nil {
			return err
		}
		e.b.WriteByte(':')
		if err := e.value(item[1], depth+1); err != nil {
			return err
		}
	}
	e.b.WriteByte('}')
	return nil
}

// decode reads JSON in the order in which it is written. With binary, {"$bytes": "base64"} becomes bytes. That is right for the answers of our own
// functions and wrong for an input, whose sender could turn an object into something that the program does not expect.
func decode(b jsontext.Value, binary bool) (starlark.Value, error) {
	if len(b) == 0 {
		return starlark.None, nil
	}
	d := jsontext.NewDecoder(bytes.NewReader(b))
	v, err := decodeOne(d, binary)
	if err != nil {
		return nil, err
	}
	if _, err := d.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errors.New("more follows after the JSON value")
	}
	return v, nil
}

func decodeOne(d *jsontext.Decoder, binary bool) (starlark.Value, error) {
	if d.StackDepth() > maxDepth {
		return nil, fmt.Errorf("the JSON value is nested deeper than %d levels", maxDepth)
	}
	t, err := d.ReadToken()
	if err != nil {
		return nil, err
	}
	switch t.Kind() {
	case 'n':
		return starlark.None, nil
	case 't', 'f':
		return starlark.Bool(t.Bool()), nil
	case '"':
		return starlark.String(t.String()), nil
	case '0':
		return numeral(t.String())
	case '[':
		var list []starlark.Value
		for d.PeekKind() != ']' {
			v, err := decodeOne(d, binary)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := d.ReadToken()
		return starlark.NewList(list), err
	case '{':
		dict := new(starlark.Dict)
		for d.PeekKind() != '}' {
			name, err := d.ReadToken()
			if err != nil {
				return nil, err
			}
			key := starlark.String(name.String()) // before the next token, which uses its memory again
			v, err := decodeOne(d, binary)
			if err != nil {
				return nil, err
			}
			if err := dict.SetKey(key, v); err != nil {
				return nil, err
			}
		}
		if _, err := d.ReadToken(); err != nil {
			return nil, err
		}
		if s, found, _ := dict.Get(starlark.String(bytesName)); binary && found && dict.Len() == 1 {
			if s, ok := s.(starlark.String); ok {
				b, err := base64.StdEncoding.DecodeString(string(s))
				return starlark.Bytes(b), err
			}
		}
		return dict, nil
	}
	return nil, errors.New("this is not JSON")
}

func numeral(s string) (starlark.Value, error) {
	if len(s) > maxDigits/3 { // before it is parsed: that takes time as well
		return nil, errors.New("a number is too long")
	}
	if !strings.ContainsAny(s, ".eE") {
		if i, ok := new(big.Int).SetString(s, 10); ok {
			if i.BitLen() > maxDigits { // encode could not write it
				return nil, errors.New("a number is too long")
			}
			return starlark.MakeBigInt(i), nil
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil, errors.New("a number is out of range")
	}
	return starlark.Float(f), nil
}
