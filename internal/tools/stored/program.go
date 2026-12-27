package stored

import (
	"container/list"
	"context"
	"fmt"
	"sync"
	"uuid"

	"golang.org/x/sync/singleflight"

	"example.com/gatehouse/internal/core"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/tools/stored/db"
)

// programs keeps the texts of the programs that were called last. They are not in the snapshot: two thousand tools can have half a gigabyte of code,
// and most of them are not called on every replica.
type programs struct {
	read func(ctx context.Context, e *entry) (*program, error)
	most int

	flight singleflight.Group

	mu    sync.Mutex
	size  int
	order *list.List // of *program, the last used first
	by    map[string]*list.Element
}

type program struct {
	key  string
	size int
	*executorv1.Program
}

func newPrograms(read func(context.Context, *entry) (*program, error), most int) *programs {
	return &programs{read: read, most: most, order: list.New(), by: map[string]*list.Element{}}
}

// get returns the program of a version. Many calls at once read it once.
func (p *programs) get(ctx context.Context, e *entry) (*program, error) {
	key := e.sourceKey()
	if x := p.kept(key); x != nil {
		return x, nil
	}
	c := p.flight.DoChan(key, func() (any, error) {
		if x := p.kept(key); x != nil { // the reading before this one ended after the look above
			return x, nil
		}
		// Whoever came first can leave, and the others still wait for it.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), loading)
		defer cancel()
		x, err := p.read(ctx, e)
		if err != nil {
			return nil, err
		}
		x.key = key
		p.keep(x)
		return x, nil
	})
	select {
	case r := <-c:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*program), nil //nolint:errcheck,forcetypeassert // it is what the function above returns
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *programs) kept(key string) *program {
	p.mu.Lock()
	defer p.mu.Unlock()
	x := p.by[key]
	if x == nil {
		return nil
	}
	p.order.MoveToFront(x)
	return x.Value.(*program) //nolint:errcheck,forcetypeassert // nothing else is in the list
}

func (p *programs) keep(x *program) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.by[x.key] != nil || x.size > p.most {
		return
	}
	p.by[x.key] = p.order.PushFront(x)
	for p.size += x.size; p.size > p.most; {
		p.remove(p.order.Back())
	}
}

// drop forgets a program that the executor has not accepted, so that the next call reads what the database has then.
func (p *programs) drop(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if x := p.by[key]; x != nil {
		p.remove(x)
	}
}

func (p *programs) remove(x *list.Element) {
	out := p.order.Remove(x).(*program) //nolint:errcheck,forcetypeassert // nothing else is in the list
	delete(p.by, out.key)
	p.size -= out.size
}

// load reads a program from the database. The signature is the one that the provider has checked, and not what the row has now: the executor does not know
// which tool was asked for, and would run any other version that is signed. With this one it accepts the manifest of this version, and the code of that.
func (r *Runtime) load(ctx context.Context, e *entry) (*program, error) {
	r.metrics.loads.Inc()
	ids := []uuid.UUID{e.id}
	for _, id := range e.modules {
		ids = append(ids, id)
	}
	rows, err := db.New(r.o.Pool).Codes(ctx, ids)
	if err != nil {
		return nil, core.Errorf(core.Unavailable, "the code of this tool cannot be read at the moment, try again shortly").Because(err)
	}
	by := make(map[uuid.UUID]*db.CodesRow, len(rows))
	for i := range rows {
		by[rows[i].ID] = &rows[i]
	}
	gone := core.Errorf(core.Unavailable, "this tool was changed a moment ago, try again shortly")
	main := by[e.id]
	if main == nil {
		return nil, gone
	}
	size, modules := len(main.Code)+len(main.Manifest), make(map[string]string, len(e.modules))
	for name, id := range e.modules {
		m := by[id]
		if m == nil {
			return nil, gone.Because(fmt.Errorf("the module %s is not there", name))
		}
		modules[name] = m.Code
		size += len(name) + len(m.Code)
	}
	return &program{size: size, Program: executorv1.Program_builder{
		Source: &main.Code, Modules: modules, Manifest: main.Manifest, Signature: []byte(e.signature), KeyId: &e.keyID,
	}.Build()}, nil
}
