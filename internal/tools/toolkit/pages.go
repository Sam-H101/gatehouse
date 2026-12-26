package toolkit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"time"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// Place is where a list goes on. A caller gets it sealed, for two reasons: what the datanode remembers can be the name of a file that the caller may
// not see, and nobody should be able to ask with a place of their own making.
type Place struct {
	At     string   `json:"a,omitzero"` // the cursor of the datanode
	Skip   int      `json:"s,omitzero"` // entries of its page that were seen already
	Size   int32    `json:"n"`          // of its page, because Skip counts in it
	Commit string   `json:"c,omitzero"` // a list of a repository stays at the commit where it began
	Of     [32]byte `json:"o"`          // tool and arguments
}

const (
	placeLabel = "tools.cursor"
	// PageSize is how many entries one question to the datanode brings when most of them may be left out.
	PageSize = 1000
	// mostRounds bounds the questions for one page. A caller who sees one file in ten thousand gets an empty page and a place to go on from.
	mostRounds = 20
	// pageTime ends a page whose rounds are slow, long before the call would be out of time.
	pageTime = 10 * time.Second
	// padding is what the length of a place is rounded up to. The names in it are often hidden ones, and their length would show in that of the cursor.
	padding = 256
)

// about binds a place to one question. Callers may change the size of the pages in between.
func about(call *catalog.Call) ([32]byte, error) {
	args := maps.Clone(call.Args)
	delete(args, "cursor")
	delete(args, "limit")
	b, err := json.Marshal(args) // sorted by name
	if err != nil {
		return [32]byte{}, fmt.Errorf("the arguments of a list: %w", err)
	}
	return sha256.Sum256(append([]byte(call.Tool.Name+"\n"+call.Principal.Key()+"\n"), b...)), nil
}

// Seal makes the cursor for a caller.
func (k *Kit) Seal(ctx context.Context, call *catalog.Call, p *Place) (string, error) {
	if p == nil {
		return "", nil
	}
	of, err := about(call)
	if err != nil {
		return "", err
	}
	p.Of = of
	b, err := jsonv2.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("the place in a list: %w", err)
	}
	b = append(b, bytes.Repeat([]byte{' '}, padding-1-(len(b)+padding-1)%padding)...)
	if b, err = k.Box.Seal(ctx, placeLabel, b); err != nil {
		return "", fmt.Errorf("seal the place in a list: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Open reads a cursor. An empty one is the beginning.
func (k *Kit) Open(ctx context.Context, call *catalog.Call, cursor string) (Place, error) {
	if cursor == "" {
		return Place{}, nil
	}
	wrong := func() (Place, error) {
		e := core.Errorf(core.Invalid, "this cursor does not belong to this list: use the one of the last result, with the same arguments, or begin again without one")
		e.Field = "cursor"
		return Place{}, e
	}
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return wrong()
	}
	if b, err = k.Box.Open(ctx, placeLabel, b); err != nil {
		return wrong()
	}
	var p Place
	if err := jsonv2.Unmarshal(b, &p); err != nil {
		return wrong()
	}
	if of, err := about(call); err != nil || of != p.Of {
		return wrong()
	}
	return p, nil
}

// Batch is one answer of the datanode.
type Batch[T any] struct {
	Items []T
	Next  string // empty: there are no more
}

// Fill reads until it has limit items that keep accepts, or until room bytes are used up. keep returns how much of the room an item takes. few says
// that keep refuses many, so larger pages are asked for. next is nil at the end of the list.
//
// How many were left out shows in nothing but the time that it takes.
func Fill[T any](ctx context.Context, from Place, limit, room int, few bool, read func(ctx context.Context, at string, size int32) (Batch[T], error),
	keep func(*T) (cost int, ok bool),
) (out []T, next *Place, err error) {
	at := from
	if at.Size == 0 {
		at.Size = int32(min(limit, PageSize)) //nolint:gosec // G115: PageSize at most
		if few {
			at.Size = PageSize
		}
	}
	start := time.Now()
	for range mostRounds {
		b, err := read(ctx, at.At, at.Size)
		if err != nil {
			return nil, nil, err
		}
		for i := min(at.Skip, len(b.Items)); i < len(b.Items); i++ {
			cost, ok := keep(&b.Items[i])
			if !ok {
				continue
			}
			if len(out) == limit || cost > room && len(out) > 0 {
				at.Skip = i
				return out, &at, nil
			}
			room -= cost
			out = append(out, b.Items[i])
		}
		if b.Next == "" || b.Next == at.At {
			return out, nil, nil
		}
		at.At, at.Skip = b.Next, 0
		if len(out) == limit || time.Since(start) > pageTime {
			break
		}
	}
	return out, &at, nil
}

// Room is how many bytes the entries of a list may take. An entry is in the result twice, as JSON and as text, and the engine cuts what is longer
// than MaxOutput.
func (k *Kit) Room() int { return int(min(k.MaxOutput, 64<<20)) * 3 / 4 }
