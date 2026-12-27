package rpcrole

import (
	"context"
	"sync"
	"sync/atomic"

	"google.golang.org/grpc/balancer"
	"google.golang.org/grpc/balancer/base"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/status"

	"example.com/gatehouse/internal/core"
)

const balancerName = "gatehouse_fewest_calls"

func init() {
	balancer.Register(fewest{})
}

// fewest is the balancer. Every connection has its own, because its pickers ask for new addresses.
type fewest struct{}

func (fewest) Name() string { return balancerName }

func (fewest) Build(conn balancer.ClientConn, o balancer.BuildOptions) balancer.Balancer {
	b := builder{lookAgain: func() { conn.ResolveNow(resolver.ResolveNowOptions{}) }}
	return base.NewBalancerBuilder(balancerName, b, base.Config{}).Build(conn, o)
}

// builder makes a picker whenever a replica comes or goes.
type builder struct{ lookAgain func() }

func (b builder) Build(info base.PickerBuildInfo) balancer.Picker {
	if len(info.ReadySCs) == 0 {
		return base.NewErrPicker(balancer.ErrNoSubConnAvailable)
	}
	p := &picker{lookAgain: b.lookAgain}
	for conn, i := range info.ReadySCs {
		p.replicas = append(p.replicas, &replica{conn: conn, addr: i.Address.Addr})
	}
	return p
}

type replica struct {
	conn balancer.SubConn
	addr string
	open atomic.Int64
}

// picker chooses the replica with the fewest open calls. Runs of code differ a lot in length, so taking turns would send new ones to a replica
// that is still busy with long ones. It only knows the calls of this process and forgets them when a replica comes or goes, which is good enough:
// a replica without a free place says so, and Elsewhere goes on to the next.
type picker struct {
	replicas  []*replica
	turn      atomic.Uint64 // where to begin, so that equal ones take turns
	lookAgain func()
}

func (p *picker) Pick(info balancer.PickInfo) (balancer.PickResult, error) {
	a, _ := info.Ctx.Value(askedKey{}).(*asked)
	var best *replica
	least := int64(0)
	first := p.turn.Add(1)
	for i := range p.replicas {
		r := p.replicas[(first+uint64(i))%uint64(len(p.replicas))] //nolint:gosec // an index is not negative
		if a.has(r.addr) {
			continue
		}
		if n := r.open.Load(); best == nil || n < least {
			best, least = r, n
		}
	}
	if best == nil {
		// Otherwise a replica that is back, or that the autoscaler added, is found only when a connection ends. The resolver looks only when it is asked to,
		// and at most every two seconds: see tlsid/names.go.
		p.lookAgain()
		return balancer.PickResult{}, a.exhausted()
	}
	a.goes(best.addr)
	best.open.Add(1)
	return balancer.PickResult{SubConn: best.conn, Done: func(balancer.DoneInfo) { best.open.Add(-1) }}, nil
}

// asked is what one Elsewhere knows about the replicas. All methods work on nil, for calls outside of it.
type asked struct {
	mu   sync.Mutex
	last string
	not  map[string]bool
	none bool // no replica was left at the last pick
}

type askedKey struct{}

func (a *asked) has(addr string) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.not[addr]
}

func (a *asked) goes(addr string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.last = addr
}

func (a *asked) exhausted() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.none = true
	return status.Error(codes.Unavailable, "every replica was asked")
}

// next strikes out the replica of the last call. more is false when that call reached none, and asked is false when none was left for it.
func (a *asked) next() (more, asked bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last == "" || a.none {
		return false, !a.none
	}
	a.not[a.last], a.last = true, ""
	return true, true
}

// Elsewhere makes one call, and as long as no work was begun, again on a replica that was not asked yet. try makes exactly one call with the
// context that it gets, and says whether work was begun: for a stream, whether any message came back. Then its error is final, because the work
// could be done twice. Otherwise a replica that is Busy, or that cannot be reached, is left out and the next one is asked. When none is left,
// the answer is that of a busy one, if there was any.
//
// A replica that disappears without a word may have begun. So this is only for work whose first effect outside the replica is a message
// to the caller, which holds for all methods of the executor.
func Elsewhere(ctx context.Context, try func(ctx context.Context) (began bool, err error)) error {
	a := &asked{not: map[string]bool{}}
	ctx = context.WithValue(ctx, askedKey{}, a)
	var last error
	for {
		began, err := try(ctx)
		if err == nil || began {
			return err
		}
		if !IsBusy(err) && !core.Is(err, core.Unavailable) {
			return err
		}
		more, asked := a.next()
		if last == nil || asked && !IsBusy(last) {
			last = err
		}
		if !more {
			return last
		}
	}
}
