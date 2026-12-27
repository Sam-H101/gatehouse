package ratelimit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/valkey-io/valkey-go"

	"example.com/gatehouse/internal/config"
)

// The login of Gatehouse needs these commands on the keys {gh}:* and nothing else:
//
//	hello auth ping client|setinfo client|setname client|id client|capa evalsha eval time get set zadd zrem zcard
//	zremrangebyscore pexpire, and for a cluster also: cluster|slots cluster|shards
//
// Do not give it the category @connection, which contains CLIENT KILL and CLIENT PAUSE. An evicted key resets a limit, so the
// server needs maxmemory-policy noeviction or volatile-ttl.

//go:embed admit.lua
var admitLua string

//go:embed renew.lua
var renewLua string

//go:embed raise.lua
var raiseLua string

const (
	prefix      = "{gh}:" // one hash slot, so that a script also works on a cluster
	maxFailures = 3
	scriptBatch = 500 // keys per script, because a script stops the whole server while it runs
)

type valkeyConn struct {
	option valkey.ClientOption
	client atomic.Pointer[valkey.Client]
	admit  *valkey.Lua
	renew  *valkey.Lua
	lift   *valkey.Lua

	timeout time.Duration // of one question on the path of a call
	lease   time.Duration
	every   time.Duration // between two renewals
	retry   time.Duration // between two attempts while Valkey is down

	failures atomic.Int32
	open     atomic.Bool   // Valkey is down: nobody asks it but the loop
	tripped  chan struct{} // open became true
	closing  sync.Mutex    // no new client after close
	closed   bool
	seconds  func(time.Duration)
	conns    atomic.Int32 // that are not closed yet
}

var errNotConnected = errors.New("not connected to Valkey")

func newValkeyConn(c config.Valkey) (*valkeyConn, error) {
	o := valkey.ClientOption{
		InitAddress: c.Addresses, Username: c.Username, Password: c.Password.Reveal(), ClientName: "gatehouse",
		DisableCache:  true, // it would need CLIENT TRACKING
		DisableRetry:  true, // a lost question goes to the limits in memory at once
		ClusterOption: valkey.ClusterOption{MaxMovedRedirections: maxRedirects},
		Dialer:        net.Dialer{Timeout: time.Second, KeepAlive: 5 * time.Second}, ConnWriteTimeout: time.Second,
	}
	if c.CA != "" && !c.TLS {
		return nil, errors.New("valkey.ca is set, but valkey.tls is off")
	}
	if c.TLS {
		o.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if c.CA != "" {
			pem, err := os.ReadFile(c.CA)
			if err != nil {
				return nil, fmt.Errorf("valkey.ca: %w", err)
			}
			o.TLSConfig.RootCAs = x509.NewCertPool()
			if !o.TLSConfig.RootCAs.AppendCertsFromPEM(pem) {
				return nil, errors.New("valkey.ca: no certificate in the file")
			}
		}
	}
	v := &valkeyConn{
		admit: valkey.NewLuaScript(admitLua), renew: valkey.NewLuaScript(renewLua), lift: valkey.NewLuaScript(raiseLua),
		timeout: 50 * time.Millisecond, lease: 15 * time.Second, every: 5 * time.Second, retry: 500 * time.Millisecond,
		tripped: make(chan struct{}, 1), seconds: func(time.Duration) {},
	}
	o.DialCtxFn = dialer(&v.conns)
	v.option = o
	return v, nil
}

// connect makes the client. Later interruptions are repaired by the client itself.
func (v *valkeyConn) connect() error {
	if v.client.Load() != nil {
		return nil
	}
	c, err := valkey.NewClient(v.option)
	if err != nil {
		return err
	}
	v.closing.Lock()
	defer v.closing.Unlock()
	if v.closed {
		c.Close()
		return valkey.ErrClosing
	}
	v.client.Store(&c)
	return nil
}

func (v *valkeyConn) close() {
	v.closing.Lock()
	defer v.closing.Unlock()
	v.closed = true
	if c := v.client.Load(); c != nil {
		(*c).Close()
	}
}

// trip stops all questions. It reports whether they were still running.
func (v *valkeyConn) trip() bool {
	if !v.open.CompareAndSwap(false, true) {
		return false
	}
	select {
	case v.tripped <- struct{}{}:
	default:
	}
	return true
}

func (v *valkeyConn) answered() {
	if v.failures.Load() != 0 {
		v.failures.Store(0)
	}
}

type status int

const (
	answerRefused  status = 0
	answerAdmitted status = 1
	answerUnknown  status = 2 // a daily count is missing
)

type answer struct {
	status status
	key    int // which limit refused, counted over rates, slots and quotas
	wait   time.Duration
	day    int64
}

// decide asks the script once. seeds are the counts of day, for quotas that Valkey does not know.
func (v *valkeyConn) decide(ctx context.Context, id string, q request, day int64, seeds []int64) (answer, error) {
	c := v.client.Load()
	if c == nil {
		return answer{}, errNotConnected
	}
	keys := make([]string, 0, len(q.rates)+len(q.slots)+len(q.quotas))
	args := make([]string, 0, 5+2*len(q.rates)+len(q.slots)+2*len(q.quotas))
	args = append(args, strconv.Itoa(len(q.rates)), strconv.Itoa(len(q.slots)), id, strconv.FormatInt(v.lease.Milliseconds(), 10), strconv.FormatInt(day, 10))
	for _, r := range q.rates {
		keys = append(keys, prefix+"r:"+r.Key)
		args = append(args, strconv.FormatInt(r.step(), 10), strconv.Itoa(r.Burst))
	}
	for _, s := range q.slots {
		keys = append(keys, prefix+"c:"+s.Key)
		args = append(args, strconv.Itoa(s.Max))
	}
	for i, d := range q.quotas {
		seed := int64(0)
		if i < len(seeds) {
			seed = seeds[i]
		}
		keys = append(keys, prefix+"q:"+d.Key)
		args = append(args, strconv.FormatInt(d.Max, 10), strconv.FormatInt(seed, 10))
	}
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	start := time.Now()
	res, err := v.admit.Exec(ctx, *c, keys, args).AsIntSlice()
	v.seconds(time.Since(start))
	if err != nil {
		return answer{}, err
	}
	if len(res) != 4 || res[0] < 0 || res[0] > 2 || res[0] != 1 && (res[1] < 1 || res[1] > int64(len(keys))) {
		return answer{}, fmt.Errorf("unexpected answer %v", res)
	}
	return answer{status(res[0]), int(res[1]) - 1, time.Duration(res[2]) * time.Millisecond, res[3]}, nil
}

// free removes leases.
func (v *valkeyConn) free(ctx context.Context, leases map[string][]string) error {
	c := v.client.Load()
	if c == nil {
		return errNotConnected
	}
	ctx, cancel := context.WithTimeout(ctx, v.timeout+time.Duration(len(leases))*100*time.Microsecond)
	defer cancel()
	cmds := make(valkey.Commands, 0, len(leases))
	for id, keys := range leases {
		for _, k := range keys {
			cmds = append(cmds, (*c).B().Zrem().Key(prefix+"c:"+k).Member(id).Build())
		}
	}
	var errs error
	for _, r := range (*c).DoMulti(ctx, cmds...) {
		if err := r.Error(); err != nil && errs == nil {
			errs = err
		}
	}
	return errs
}

func (v *valkeyConn) raise(ctx context.Context, day int64, batch []usage) error {
	c := v.client.Load()
	if c == nil {
		return errNotConnected
	}
	keys, args := make([]string, len(batch)), make([]string, 1+len(batch))
	args[0] = strconv.FormatInt(day, 10)
	for i, u := range batch {
		keys[i], args[i+1] = prefix+"q:"+u.key, strconv.FormatInt(u.used, 10)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return v.lift.Exec(ctx, *c, keys, args).Error()
}

// extend renews leases, or puts them back.
func (v *valkeyConn) extend(ctx context.Context, leases map[string][]string) error {
	c := v.client.Load()
	if c == nil {
		return errNotConnected
	}
	var keys []string
	args := []string{strconv.FormatInt(v.lease.Milliseconds(), 10)}
	send := func() error {
		if len(keys) == 0 {
			return nil
		}
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		err := v.renew.Exec(ctx, *c, keys, args).Error()
		keys, args = nil, args[:1:1]
		return err
	}
	for id, ks := range leases {
		for _, k := range ks {
			keys, args = append(keys, prefix+"c:"+k), append(args, id)
		}
		if len(keys) >= scriptBatch {
			if err := send(); err != nil {
				return err
			}
		}
	}
	return send()
}

// valkeyLoop renews the leases of running calls and, after a failure, waits for Valkey to come back.
func (l *Limits) valkeyLoop(ctx context.Context) {
	v := l.valkey
	t := time.NewTimer(v.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-v.tripped:
		}
		if v.open.Load() {
			if err := l.comeBack(ctx); err != nil {
				if ctx.Err() == nil && l.away.Due(l.now()) {
					l.log.Error("Valkey still does not answer: every replica applies its share of the limits from memory", "error", err)
				}
				t.Reset(v.retry)
				continue
			}
			l.away.Over()
			l.log.Info("Valkey answers again: the limits are shared")
		} else if err := l.renewLeases(ctx); err != nil && ctx.Err() == nil {
			l.valkeyFailed(err)
		}
		t.Reset(v.every)
	}
}

// comeBack prepares Valkey for all the calls that come once it is in use again: it must take writes, know the calls that are
// running, and know what was used of the daily quotas in the meantime.
func (l *Limits) comeBack(ctx context.Context) error {
	v := l.valkey
	if err := v.connect(); err != nil {
		return err
	}
	// No caller can have a key with a control character.
	probe := request{rates: []Rate{{Key: "\x00probe", PerMinute: minute, Burst: minute}}}
	if _, err := v.decide(ctx, "probe", probe, 0, nil); err != nil {
		return err
	}
	if err := l.renewLeases(ctx); err != nil {
		return err
	}
	if err := l.write(ctx); err != nil { // the loop of the daily counts goes on trying
		l.log.Warn("Valkey is back, but the daily counts cannot be written", "error", err)
	}
	if err := l.raise(ctx); err != nil {
		return err
	}
	v.failures.Store(0)
	v.open.Store(false)
	return nil
}

func (l *Limits) renewLeases(ctx context.Context) error {
	l.mu.Lock()
	held, ended := maps.Clone(l.leases), l.orphans
	l.orphans = map[string][]string{}
	l.mu.Unlock()
	return l.renew(ctx, held, ended)
}

// renew extends the leases that were held a moment ago and removes those of calls that have ended.
func (l *Limits) renew(ctx context.Context, held, ended map[string][]string) error {
	err := l.valkey.extend(ctx, held)
	// A call that ended meanwhile removed its lease, perhaps before the renewal put it back: remove it again.
	l.mu.Lock()
	for id, keys := range held {
		if _, running := l.leases[id]; !running {
			ended[id] = keys
		}
	}
	l.mu.Unlock()
	if err == nil && len(ended) > 0 {
		for ids := range slices.Chunk(slices.Collect(maps.Keys(ended)), scriptBatch) {
			part := make(map[string][]string, len(ids))
			for _, id := range ids {
				part[id] = ended[id]
			}
			if err = l.valkey.free(ctx, part); err != nil {
				break
			}
			for _, id := range ids {
				delete(ended, id)
			}
		}
	}
	if err != nil {
		l.mu.Lock()
		for id, keys := range ended {
			if len(l.orphans) < maxOrphans {
				l.orphans[id] = keys
			}
		}
		l.mu.Unlock()
	}
	return err
}
