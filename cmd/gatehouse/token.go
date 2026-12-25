package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
)

func (c *cli) tokenCreate(ctx context.Context, args []string) error {
	f := c.flags("token create", "Makes an API token directly in the database, for a new installation and for emergencies. The token is printed once, "+
		"alone, on the standard output. It can do what the agent may do, and with a person only what both may do.", true)
	var r app.TokenRequest
	f.StringVar(&r.Agent, "agent", "", "`slug` of the agent that uses the token (required)")
	f.BoolVar(&r.CreateAgent, "create-agent", false, "make the agent when it does not exist")
	f.StringVar(&r.AgentName, "agent-name", "", "`name` of the new agent; default: the slug")
	f.BoolVar(&r.Headless, "headless", false, "the new agent may act without a person")
	roles := f.String("role", "", "global `roles` to give to the agent, separated by commas; \"connect\" is the least that is of any use")
	f.StringVar(&r.User, "user", "", "`person` that the agent acts for, by id or e-mail address; they must have signed in before")
	userRoles := f.String("user-role", "", "global `roles` to give to that person, separated by commas; the token can do only what a role of the agent "+
		"and a role of the person both allow")
	f.StringVar(&r.Name, "name", "made on the command line", "`name` of the token in lists")
	scopes := f.String("scopes", core.ScopeMCP, "scopes, separated by commas: "+strings.Join(core.Scopes, ", "))
	networks := f.String("networks", "", "address `ranges` that may use the token, separated by commas; default: from anywhere")
	f.DurationVar(&r.Life, "expires", 30*24*time.Hour, "life of the token, at most auth.api_token_max")
	if err := f.parse(args); err != nil {
		return err
	}
	if r.Agent == "" {
		return f.wrong("--agent is missing")
	}
	r.Roles, r.UserRoles, r.Scopes = list(*roles), list(*userRoles), list(*scopes)
	if r.User == "" && len(r.UserRoles) > 0 {
		return f.wrong("--user-role needs --user")
	}
	for _, s := range list(*networks) {
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() {
			return f.wrong("--networks: %q is not a range such as 192.0.2.0/24", s)
		}
		r.Networks = append(r.Networks, p)
	}
	cfg, err := config.LoadFor(f.config, c.environ, "database.url")
	if err != nil {
		return err
	}
	if !f.set("expires") {
		r.Life = min(r.Life, cfg.Auth.APITokenMax)
	}
	log, err := c.logger(cfg, "")
	if err != nil {
		return err
	}
	pool, err := app.OpenDatabase(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	t, err := app.CreateToken(ctx, pool, r, cfg.Auth.APITokenMax, host+" (command line)", log)
	if t != nil { // it exists even when the audit log could not get its last line
		if _, err := fmt.Fprintln(c.stdout, t.Text); err != nil {
			return err
		}
		who := "acts on its own"
		if t.UserName != "" {
			who = "acts for " + t.UserName
		}
		created := ""
		if t.NewAgent {
			created = " (new)"
		}
		_, _ = fmt.Fprintf(c.stderr, "Token %s for the agent %s%s, which %s. It ends at %s and cannot be shown again.\n",
			t.ID, r.Agent, created, who, t.ExpiresAt.UTC().Format(time.RFC3339))
		if len(t.Bound) > 0 {
			_, _ = fmt.Fprintf(c.stderr, "The agent has these roles now: %s.\n", strings.Join(t.Bound, ", "))
		}
		if len(t.UserBound) > 0 {
			_, _ = fmt.Fprintf(c.stderr, "%s has these roles now: %s.\n", t.UserName, strings.Join(t.UserBound, ", "))
		}
		if err == nil && len(t.Tools) == 0 {
			_, _ = fmt.Fprintf(c.stderr, "But a client with this token sees no tool: %s\n", missing(t))
		}
	}
	return err
}

// missing says why a token shows no tool, and what helps.
func missing(t *app.CreatedToken) string {
	const user = "and --role is for the agent only. Give the person one with --user-role, for example --user-role connect."
	switch person := t.UserName != ""; {
	case person && !t.UserAllows && !t.AgentAllows:
		return "neither the agent nor " + t.UserName + " has a role that allows one. Give the agent one with --role and the person one with --user-role."
	case person && !t.UserAllows:
		return t.UserName + " has no role that allows one, " + user
	case !t.AgentAllows:
		return "the agent has no role that allows one. Give it one with --role, for example --role connect."
	}
	return "no tool is allowed by everything that counts: the roles of the agent, those of the person, and the scopes of the token."
}
