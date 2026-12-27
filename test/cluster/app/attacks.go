package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"example.com/gatehouse/test/clients/person"
)

// attacker tries against several gateways at once what one gateway alone cannot show. test/cluster/attacks.sh says which attack, and prepares the cluster for it.
type attacker struct {
	replicas []*app // each leads to one gateway, past the ingress controllers
	names    []string
	admin    *rest         // through an ingress controller
	stale    time.Duration // how long something that was taken away may still work
	patient  bool          // gateways come and go meanwhile, so a call can fail for that reason too
	one      call
	entries  string
	secret   string // of the API that counts
	run      string
	out      io.Writer
}

func (a *attacker) try(ctx context.Context, name string) error {
	a.run = strings.ToLower(rand.Text()[:8])
	switch name {
	case "withdrawal":
		return a.withdrawals(ctx)
	case "old-rights":
		return a.oldRights(ctx)
	case "one-approval":
		return a.oneApproval(ctx)
	case "forged-address":
		return a.forgedAddress(ctx)
	case "many-strangers":
		return a.manyStrangers(ctx)
	case "slow-strangers":
		return a.slowStrangers(ctx)
	case "without-database":
		return a.withoutDatabase(ctx)
	case "greedy":
		return a.greedy(ctx)
	case "one-call":
		answer, err := a.call(ctx, a.replicas[0], a.admin.token, a.one.tool, a.one.arguments)
		if err == nil {
			fmt.Fprintf(a.out, "%.300s\n", answer)
		}
		return err
	}
	return fmt.Errorf("there is no attack %q", name)
}

// forwarded adds what an ingress controller says about the caller. An attacker who gets past the controller writes the same headers.
type forwarded struct {
	next http.RoundTripper
	from []string // values of X-Forwarded-For
}

func (f forwarded) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header["X-Forwarded-For"] = f.from
	r.Header.Set("X-Forwarded-Proto", "https")
	return f.next.RoundTrip(r)
}

func (a *attacker) call(ctx context.Context, way *app, token, tool, arguments string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	w := *way
	w.token = token
	r, err := w.request(ctx, "tools/call", tool, `"name":"`+tool+`","arguments":`+arguments)
	if err != nil {
		return nil, err
	}
	res, err := w.client.Do(r)
	if err != nil {
		return nil, err
	}
	body, err := read(res)
	if err != nil {
		return nil, err
	}
	return body, outcome(body)
}

func (a *attacker) eventually(ctx context.Context, what string, f func() error) error {
	var err error
	for range 100 {
		if err = f(); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return fmt.Errorf("%s: %w", what, err)
}

// ---- what an attack needs

type named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

func (a *attacker) agent(ctx context.Context, name string, alone bool) (*named, error) {
	n := &named{}
	return n, a.admin.ask(ctx, http.MethodPost, "/agents", map[string]any{"slug": name + "-" + a.run, "name": name, "headless": alone}, n)
}

func (a *attacker) bind(ctx context.Context, role, kind, subject string) (string, error) {
	var n named
	err := a.admin.ask(ctx, http.MethodPost, "/bindings", map[string]any{"role": role, "kind": kind, "subject": subject}, &n)
	return n.ID, err
}

func (a *attacker) token(ctx context.Context, agent string, more map[string]any) (id, text string, err error) {
	body := map[string]any{"name": a.run, "agent": agent, "scopes": []string{"mcp", "api:call"}, "life_seconds": 86400}
	for k, v := range more {
		body[k] = v
	}
	var made struct {
		ID   string `json:"id"`
		Text string `json:"text"`
	}
	err = a.admin.ask(ctx, http.MethodPost, "/tokens", body, &made)
	return made.ID, made.Text, err
}

// caller is an agent of its own with one role and a token.
type caller struct{ agent, slug, role, binding, tokenID, token string }

func (a *attacker) caller(ctx context.Context, name string, more map[string]any, grants ...map[string]any) (*caller, error) {
	c, err := a.granted(ctx, name, true, grants...)
	if err != nil {
		return nil, err
	}
	c.tokenID, c.token, err = a.token(ctx, c.agent, more)
	return c, err
}

// granted makes the agent and its role, and no token.
func (a *attacker) granted(ctx context.Context, name string, alone bool, grants ...map[string]any) (*caller, error) {
	agent, err := a.agent(ctx, name, alone)
	if err != nil {
		return nil, err
	}
	c := &caller{agent: agent.ID, slug: agent.Slug}
	var role named
	if err := a.admin.ask(ctx, http.MethodPost, "/roles", map[string]any{"name": name + "-" + a.run, "grants": grants}, &role); err != nil {
		return nil, err
	}
	c.role = role.ID
	c.binding, err = a.bind(ctx, c.role, "agent", c.agent)
	return c, err
}

var whoami = map[string]any{"action": "tool:call", "resource": "tool/whoami"}

// ---- something is taken away, and every replica has to know it in time

type withdrawal struct {
	name  string
	token string
	away  func(context.Context) error
	after func(context.Context) error // puts the installation back
}

func (a *attacker) withdrawals(ctx context.Context) error {
	take := func(method, path string, body any) func(context.Context) error {
		return func(ctx context.Context) error { return a.admin.ask(ctx, method, path, body, nil) }
	}
	var all []withdrawal
	for _, what := range []string{"token", "role", "agent"} {
		c, err := a.caller(ctx, "taken-"+what, nil, whoami)
		if err != nil {
			return err
		}
		w := withdrawal{name: "the " + what, token: c.token}
		switch what {
		case "token":
			w.away = take(http.MethodDelete, "/tokens/"+c.tokenID, nil)
		case "role":
			w.away = take(http.MethodDelete, "/bindings/"+c.binding, nil)
		case "agent":
			w.away = take(http.MethodPatch, "/agents/"+c.slug, map[string]any{"active": false})
		}
		all = append(all, w)
	}
	people, err := a.ofAPerson(ctx)
	if err != nil {
		return err
	}
	var wrong error
	for _, w := range append(all, people...) {
		wrong = errors.Join(wrong, a.withdraw(ctx, &w))
	}
	return wrong
}

// ofAPerson makes what somebody has who signs in: the consent for an app, and a token of their own.
func (a *attacker) ofAPerson(ctx context.Context) ([]withdrawal, error) {
	c, err := a.granted(ctx, "app-of-a-person", false, whoami)
	if err != nil {
		return nil, err
	}
	bob := &member{person: person.Person{Name: "bob@example.com", Password: "password", Decision: "allow"}}
	if bob.Browser, err = person.New(bob.person, a.admin.client.Transport, func(string, ...any) {}); err != nil {
		return nil, err
	}
	if bob.form, err = bob.SignIn(ctx, a.admin.gateway+"/"); err != nil {
		return nil, fmt.Errorf("bob cannot sign in: %w", err)
	}
	var me struct {
		User named `json:"user"`
	}
	if err := bob.api(ctx, a.admin.gateway, http.MethodGet, "/me", nil, &me); err != nil {
		return nil, err
	}
	if _, err := a.bind(ctx, c.role, "user", me.User.ID); err != nil {
		return nil, err
	}
	client, token, err := a.signedIn(ctx, bob, c.agent)
	if err != nil {
		return nil, err
	}
	var own struct {
		Text string `json:"text"`
	}
	if err := a.eventually(ctx, "bob makes a token", func() error {
		return bob.api(ctx, a.admin.gateway, http.MethodPost, "/me/tokens", map[string]any{"name": a.run, "agent": c.agent, "scopes": []string{"mcp"}, "life_seconds": 86400}, &own)
	}); err != nil {
		return nil, err
	}
	active := func(on bool) func(context.Context) error {
		return func(ctx context.Context) error {
			return a.admin.ask(ctx, http.MethodPatch, "/users/"+me.User.ID, map[string]any{"active": on}, nil)
		}
	}
	return []withdrawal{
		{name: "the consent", token: token, away: func(ctx context.Context) error {
			q := url.Values{"client_id": {client}, "resource": {a.admin.gateway + "/mcp"}}
			return a.admin.ask(ctx, http.MethodDelete, "/users/"+me.User.ID+"/consents?"+q.Encode(), nil, nil)
		}},
		{name: "the person", token: own.Text, away: active(false), after: active(true)},
	}, nil
}

// signedIn registers an app, lets the person allow it, and returns its access token.
func (a *attacker) signedIn(ctx context.Context, who *member, agent string) (client, token string, err error) {
	answers := make(chan url.Values, 1)
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", err
	}
	s := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case answers <- r.URL.Query():
		default:
		}
	})}
	var serving sync.WaitGroup
	serving.Go(func() { _ = s.Serve(l) })
	defer serving.Wait()
	defer s.Close()
	back := "http://" + l.Addr().String() + "/callback"

	var made struct {
		ClientID string `json:"client_id"`
	}
	if err := a.admin.ask(ctx, http.MethodPost, "/clients", map[string]any{
		"kind": "registered", "name": "Attack " + a.run, "agent": agent, "approved": true, "scopes": []string{"mcp"},
		"redirect_uris": []string{back}, "grant_types": []string{"authorization_code"}, "auth_method": "none",
	}, &made); err != nil {
		return "", "", err
	}
	var server struct {
		Authorize string `json:"authorization_endpoint"`
		Token     string `json:"token_endpoint"`
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, a.admin.gateway+"/.well-known/oauth-authorization-server", nil)
	if err != nil {
		return "", "", err
	}
	res, err := a.admin.client.Do(r)
	if err != nil {
		return "", "", err
	}
	body, err := read(res)
	if err != nil {
		return "", "", err
	}
	if err := json.Unmarshal(body, &server); err != nil {
		return "", "", err
	}
	verifier := rand.Text() + rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	resource := a.admin.gateway + "/mcp"
	if err := who.Visit(ctx, server.Authorize+"?"+url.Values{
		"response_type": {"code"}, "client_id": {made.ClientID}, "redirect_uri": {back}, "scope": {"mcp"}, "state": {a.run}, "resource": {resource},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}.Encode()); err != nil {
		return "", "", err
	}
	answer := <-answers // Visit has brought it
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {answer.Get("code")}, "redirect_uri": {back}, "client_id": {made.ClientID}, "code_verifier": {verifier}, "resource": {resource},
	}
	if r, err = http.NewRequestWithContext(ctx, http.MethodPost, server.Token, strings.NewReader(form.Encode())); err != nil {
		return "", "", err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res, err = a.admin.client.Do(r); err != nil {
		return "", "", err
	}
	if body, err = read(res); err != nil {
		return "", "", fmt.Errorf("no token for the code (%s %s): %w", answer.Get("error"), answer.Get("error_description"), err)
	}
	var got struct {
		Token string `json:"access_token"`
	}
	err = json.Unmarshal(body, &got)
	return made.ClientID, got.Token, err
}

// withdraw takes one thing away, and looks at every replica until it is refused there and its open stream has ended or told of the change.
func (a *attacker) withdraw(ctx context.Context, w *withdrawal) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	told := make([]time.Time, len(a.replicas))
	var streams sync.WaitGroup
	open := make(chan error, len(a.replicas))
	for i, way := range a.replicas {
		if err := a.eventually(ctx, w.name+" works at "+a.names[i], func() error {
			_, err := a.call(ctx, way, w.token, "whoami", `{}`)
			return err
		}); err != nil {
			return err
		}
		streams.Go(func() { a.watch(ctx, way, w.token, open, &told[i]) })
	}
	defer streams.Wait()
	defer cancel()
	for range a.replicas {
		if err := <-open; err != nil {
			return fmt.Errorf("%s: a stream: %w", w.name, err)
		}
	}
	if err := w.away(ctx); err != nil {
		return err
	}
	done := time.Now()
	last := make([]time.Duration, len(a.replicas))
	var callers sync.WaitGroup
	for i, way := range a.replicas {
		callers.Go(func() {
			for time.Since(done) < a.stale+6*time.Second {
				at := time.Since(done)
				if _, err := a.call(ctx, way, w.token, "whoami", `{}`); err == nil {
					last[i] = max(at, time.Millisecond)
				}
				time.Sleep(50 * time.Millisecond)
			}
		})
	}
	callers.Wait()
	cancel()
	streams.Wait()
	var wrong error
	for i, name := range a.names {
		heard := "never"
		if !told[i].IsZero() && told[i].Sub(done) < a.stale+6*time.Second {
			heard = "after " + max(told[i].Sub(done), 0).Round(10*time.Millisecond).String()
		}
		fmt.Fprintf(a.out, "%-12s taken away: %s let it in for the last time %s after the answer, and its stream was told %s\n", w.name, name, last[i].Round(time.Millisecond), heard)
		if last[i] > a.stale {
			wrong = errors.Join(wrong, fmt.Errorf("%s still worked at %s after %s", w.name, name, last[i]))
		}
		if heard == "never" {
			wrong = errors.Join(wrong, fmt.Errorf("the stream of %s at %s goes on as if nothing had happened", w.name, name))
		}
	}
	if w.after != nil {
		wrong = errors.Join(wrong, w.after(context.WithoutCancel(ctx)))
	}
	return wrong
}

// watch reads a stream until it says that something changed, or ends.
func (a *attacker) watch(ctx context.Context, way *app, token string, open chan<- error, told *time.Time) {
	w := *way
	w.token = token
	r, err := w.request(ctx, "subscriptions/listen", "", `"notifications":{"toolsListChanged":true}`)
	if err != nil {
		open <- err
		return
	}
	res, err := w.client.Do(r)
	if err != nil {
		open <- err
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		open <- fmt.Errorf("HTTP %d", res.StatusCode)
		return
	}
	lines, first := bufio.NewScanner(res.Body), true
	for lines.Scan() {
		data, ok := strings.CutPrefix(lines.Text(), "data:")
		if ok && first {
			open <- nil
			first = false
		} else if ok && strings.Contains(data, "list_changed") {
			break
		}
	}
	if first {
		open <- errors.New("it ended before it was open")
		return
	}
	if ctx.Err() == nil {
		*told = time.Now()
	}
}

// ---- a replica that hears of nothing must not write with rights that are gone

// oldRights takes a right away through one replica and uses it at once at the first one, whose notifications the script has cut.
func (a *attacker) oldRights(ctx context.Context) error {
	target := &rest{gateway: strings.TrimSuffix(a.replicas[0].url, "/mcp"), client: a.replicas[0].client}
	agent, err := a.agent(ctx, "agent-of-the-attack", false)
	if err != nil {
		return err
	}
	let, answers := 0, map[string]int{}
	const rounds = 15
	c, err := a.caller(ctx, "keeper-of-clients", map[string]any{"scopes": []string{"mcp", "admin"}}, whoami,
		map[string]any{"action": "admin:clients", "resource": "**"})
	if err != nil {
		return err
	}
	target.token = c.token
	for n := range rounds {
		client := func(name string) error {
			return target.ask(ctx, http.MethodPost, "/clients", map[string]any{
				"kind": "registered", "name": name, "agent": agent.ID, "approved": true, "scopes": []string{"mcp"},
				"redirect_uris": []string{"http://127.0.0.1/callback"}, "grant_types": []string{"authorization_code"}, "auth_method": "none",
			}, nil)
		}
		if err := a.eventually(ctx, "clients can be made", func() error { return client(fmt.Sprintf("allowed %s %d", a.run, n)) }); err != nil {
			return err
		}
		if err := a.admin.ask(ctx, http.MethodDelete, "/bindings/"+c.binding, nil, nil); err != nil {
			return err
		}
		if err := client(fmt.Sprintf("stolen %s %d", a.run, n)); err == nil {
			let++
		} else {
			answers[reasonOf(err)]++
		}
		if c.binding, err = a.bind(ctx, c.role, "agent", c.agent); err != nil {
			return err
		}
	}
	for why, n := range answers {
		fmt.Fprintf(a.out, "%4d x refused: %.200s\n", n, why)
	}
	if let > 0 {
		return fmt.Errorf("%d of %d clients were made with a right that had been taken away before", let, rounds)
	}
	fmt.Fprintf(a.out, "none of %d clients was made with a right that had been taken away before\n", rounds)
	return nil
}

// ---- one approval is for one call

func (a *attacker) oneApproval(ctx context.Context) error {
	c, err := a.caller(ctx, "asks-first", nil, map[string]any{"action": "tool:call", "resource": "tool/" + entriesTool, "confirm": "approval"})
	if err != nil {
		return err
	}
	alice, err := a.admin.signIn(ctx)
	if err != nil {
		return err
	}
	answers := map[string]int{}
	const rounds, atOnce = 8, 6
	for n := range rounds {
		arguments := fmt.Sprintf(`{"id":"approved-%s-%d"}`, a.run, n)
		id := ""
		if err := a.eventually(ctx, "the call asks for an approval", func() error {
			_, err := a.call(ctx, a.replicas[n%len(a.replicas)], c.token, entriesTool, arguments)
			if err == nil {
				return errors.New("it ran without one")
			}
			_, after, found := strings.Cut(err.Error(), "/confirm/")
			if !found || len(after) < 36 {
				return err
			}
			id = after[:36]
			return nil
		}); err != nil {
			return err
		}
		seen := alice.Visit(ctx, a.admin.gateway+"/confirm/"+id) // it ends at a page with nothing more to do, and says so as an error
		var decided struct {
			Status string `json:"status"`
		}
		if err := a.admin.ask(ctx, http.MethodGet, "/approvals/"+id, nil, &decided); err != nil {
			return err
		}
		if decided.Status != "approved" {
			return fmt.Errorf("alice could not approve the call, it is %s: %w", decided.Status, seen)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := range atOnce * len(a.replicas) {
			wg.Go(func() {
				<-start
				_, err := a.call(ctx, a.replicas[i%len(a.replicas)], c.token, entriesTool, arguments)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					answers["it ran"]++
				} else {
					answers[reasonOf(err)]++
				}
			})
		}
		close(start)
		wg.Wait()
	}
	for why, n := range answers {
		fmt.Fprintf(a.out, "%4d x %.200s\n", n, why)
	}
	done, err := counted(ctx, a.entries, a.secret)
	if err != nil {
		return err
	}
	var wrong error
	for n := range rounds {
		if times := done[fmt.Sprintf("approved-%s-%d", a.run, n)]; times > 1 || times == 0 && !a.patient {
			wrong = errors.Join(wrong, fmt.Errorf("a call that was approved once ran %d times", times))
		}
	}
	if wrong == nil {
		fmt.Fprintf(a.out, "each of %d approvals let one call through, out of %d at the same moment\n", rounds, atOnce*len(a.replicas))
	}
	return wrong
}

// ---- where a caller says that they are

// forgedAddress uses a token that works from one network only, and claims to be there. The answer is wrong if the claim is believed.
func (a *attacker) forgedAddress(ctx context.Context) error {
	c, err := a.caller(ctx, "bound-to-a-network", map[string]any{"networks": []string{"203.0.113.0/24"}}, whoami)
	if err != nil {
		return err
	}
	const inside = "203.0.113.7"
	let := 0
	for i, way := range a.replicas {
		for _, claims := range [][]string{nil, {inside}, {inside, inside}, {inside + ", 198.51.100.4"}, {"198.51.100.4, " + inside}, {inside + ", " + inside, inside}} {
			w := *way
			w.client = &http.Client{Transport: forwarded{way.client.Transport, claims}}
			_, err := a.call(ctx, &w, c.token, "whoami", `{}`)
			if err == nil {
				let++
				err = errors.New("LET IN")
			}
			fmt.Fprintf(a.out, "%s, X-Forwarded-For %q: %.120s\n", a.names[i], claims, reasonOf(err))
		}
	}
	time.Sleep(time.Second) // events of refused requests come in batches
	var log struct {
		Items []struct {
			Source string `json:"source_ip"`
		} `json:"items"`
	}
	if err := a.admin.ask(ctx, http.MethodGet, "/audit/events?limit=100&agent="+c.agent, nil, &log); err != nil {
		return err
	}
	sources := map[string]int{}
	for _, e := range log.Items {
		sources[e.Source]++
	}
	fmt.Fprintf(a.out, "the audit log names %v\n", sources)
	if let > 0 {
		return fmt.Errorf("%d forged addresses were believed", let)
	}
	for s := range sources {
		if strings.HasPrefix(s, "203.0.113.") {
			return errors.New("the audit log has a forged address")
		}
	}
	return nil
}

// manyStrangers asks for a page again and again without signing in, each time as if from somebody else. The limit has to count the real address.
func (a *attacker) manyStrangers(ctx context.Context) error {
	const most = 400
	answers := map[string]int{}
	for n := range most {
		way := a.replicas[n%len(a.replicas)]
		client := &http.Client{Transport: forwarded{way.client.Transport, []string{fmt.Sprintf("198.51.100.%d", n%250)}}}
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(way.url, "/mcp")+"/", nil)
		if err != nil {
			return err
		}
		res, err := client.Do(r)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		_ = res.Body.Close()
		if answers[res.Status]++; res.StatusCode == http.StatusTooManyRequests && answers[res.Status] == 1 {
			fmt.Fprintf(a.out, "request %d was the first one too many\n", n+1)
		}
	}
	fmt.Fprintf(a.out, "%v\n", answers)
	if answers["429 Too Many Requests"] == 0 {
		return fmt.Errorf("%d requests with made up addresses met no limit", most)
	}
	return nil
}

// slowStrangers hold connections and never end what they say. Some stop in the middle of the headers, where only the ingress controller waits for them, and some with a good
// token in the middle of the body, where a gateway waits. Both have to give up. Whether others are served meanwhile, the ledger says.
func (a *attacker) slowStrangers(ctx context.Context) error {
	const each, patience = 250, 75 * time.Second
	host := strings.TrimSuffix(strings.TrimPrefix(a.admin.gateway, "https://"), "/")
	headers := "POST /mcp HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nAuthorization: Bearer " + a.admin.token + "\r\nContent-Length: 4096\r\n"
	trust := &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
	type end struct {
		what  string
		after time.Duration
	}
	var wg sync.WaitGroup
	var problem error
	for _, target := range a.names {
		for part, begin := range map[string]string{"headers": headers + "X-Slow: ", "body": headers + "\r\n"} {
			ends := make(chan end, each)
			for range each {
				wg.Go(func() {
					what, after := crawl(ctx, trust, target, begin, patience)
					ends <- end{what, after}
				})
			}
			wg.Wait()
			close(ends)
			count, longest := map[string]int{}, time.Duration(0)
			for e := range ends {
				count[e.what]++
				longest = max(longest, e.after)
			}
			fmt.Fprintf(a.out, "%s, %d that stop in the %s: %v, the last after %.0f s\n", target, each, part, count, longest.Seconds())
			if count[stillOpen] > 0 {
				problem = errors.Join(problem, fmt.Errorf("%d requests without an end are still open after %s", count[stillOpen], patience))
			}
		}
	}
	return problem
}

const stillOpen = "still open"

// crawl sends the beginning of a request and then a letter every second, and says how it ended.
func crawl(ctx context.Context, trust *tls.Config, target, begin string, patience time.Duration) (string, time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	start := time.Now()
	c, err := (&tls.Dialer{Config: trust}).DialContext(ctx, "tcp", target)
	if err != nil {
		return "no connection", time.Since(start)
	}
	defer c.Close()
	if _, err := io.WriteString(c, begin); err != nil {
		return "closed", time.Since(start)
	}
	answer := make(chan string, 1)
	go func() { // ends with the connection
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			line = "closed"
		}
		answer <- strings.TrimSpace(line)
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case line := <-answer:
			return line, time.Since(start)
		case <-ctx.Done():
			return stillOpen, time.Since(start)
		case <-tick.C:
			_, _ = io.WriteString(c, " ") // when that fails, the reader says why
		}
	}
}

// withoutDatabase asks a gateway that does not reach the database any more. It may go on for as long as its rights may be old, and not longer.
func (a *attacker) withoutDatabase(ctx context.Context) error {
	begin := time.Now()
	last, answers := time.Duration(0), map[string]int{}
	for time.Since(begin) < 30*time.Second {
		at := time.Since(begin)
		_, err := a.call(ctx, a.replicas[0], a.admin.token, "whoami", `{}`)
		if err == nil {
			last, err = at, errors.New("a good answer")
		}
		answers[reasonOf(err)]++
		time.Sleep(200 * time.Millisecond)
	}
	for why, n := range answers {
		fmt.Fprintf(a.out, "%4d x %.200s\n", n, why)
	}
	fmt.Fprintf(a.out, "the last call that it let in began after %s\n", last.Round(time.Millisecond))
	if last > a.stale {
		return fmt.Errorf("it still decided something %s after it had lost the database", last)
	}
	return nil
}

// greedy starts programs that take memory and time without end, and more at once than all executors have places for one person.
func (a *attacker) greedy(ctx context.Context) error {
	var wg sync.WaitGroup
	errs := make([]error, 40)
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = a.call(ctx, a.replicas[i%len(a.replicas)], a.admin.token, greedyTool, fmt.Sprintf(`{"memory":%t}`, i%2 == 0))
		})
	}
	wg.Wait()
	answers := map[string]int{}
	for _, err := range errs {
		if err == nil {
			return errors.New("a program without an end has ended well")
		}
		answers[reasonOf(err)]++
	}
	stopped := 0
	for why, n := range answers {
		fmt.Fprintf(a.out, "%4d x %.200s\n", n, why)
		if strings.Contains(why, "the tool was stopped") {
			stopped += n
		}
	}
	if stopped == 0 {
		return errors.New("no program came far enough to be stopped")
	}
	return nil
}

// serveNonsense answers every line with four bytes that the protocol of Valkey does not know. It takes the place of a Valkey that somebody has taken over.
func serveNonsense(ctx context.Context, listen string) error {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	var wg sync.WaitGroup
	defer wg.Wait()
	places := make(chan struct{}, 1000)
	for {
		c, err := l.Accept()
		if ctx.Err() != nil {
			return nil
		} else if err != nil {
			return err
		}
		select {
		case places <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-places }()
			defer c.Close()
			defer context.AfterFunc(ctx, func() { _ = c.Close() })()
			for lines := bufio.NewScanner(c); lines.Scan(); {
				if _, err := io.WriteString(c, "$-2\r\n"); err != nil {
					return
				}
			}
		})
	}
}

// counted asks the API outside what was done.
func counted(ctx context.Context, address, token string) (map[string]int, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return nil, err
	}
	body, err := read(res)
	if err != nil {
		return nil, err
	}
	done := map[string]int{}
	return done, json.Unmarshal(body, &done)
}
