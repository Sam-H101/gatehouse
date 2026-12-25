// Package pgaddr reads the addresses of databases. An address holds a password, and one that is written slightly wrong puts a part of it
// where nobody expects it: into the name of the host, of the database or of an option. The driver quotes those in its errors. So everything
// here is checked before the driver connects, and no error of this package repeats what it was given.
package pgaddr

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	errForm = errors.New("must be an address such as postgres://user:password@db.example.com:5432/gatehouse")
	errAt   = errors.New("has an @ in a wrong place: in a user name or password, @ is written %40, / is %2F, ? is %3F, # is %23 and % is %25")
	errRead = errors.New("cannot be read: check the port, options such as sslmode, and the characters of the password " +
		"(percent-encoded in postgres://..., in single quotes in host=... password='...')")
	errHost   = errors.New("names a host with a character that no host name has: check the characters of the password")
	errOption = errors.New("has an option that is not known here: check the spelling and the characters of the password; " +
		"settings of the server go into options, as in options='-c name=value'")
)

// serverSettings are the options that go to the server as they are. The driver takes every unknown name for one, and the server's refusal
// quotes it.
var serverSettings = []string{
	"application_name", "client_encoding", "datestyle", "idle_in_transaction_session_timeout", "idle_session_timeout", "intervalstyle",
	"lock_timeout", "options", "role", "search_path", "statement_timeout", "timezone", "transaction_timeout",
}

var hostName = regexp.MustCompile(`^(/.*|[A-Za-z0-9._:%-]+)$`) // a directory with a socket, a name or an IP address, perhaps with its zone

// Parse reads an address in one of the two forms of libpq, postgres://... or host=... user=... It knows the pool_* settings, which
// count only for a pool. A certificate file that cannot be read is an *fs.PathError.
func Parse(s string) (*pgxpool.Config, error) {
	rest, isURL := strings.CutPrefix(s, "postgres://")
	if !isURL {
		rest, isURL = strings.CutPrefix(s, "postgresql://")
	}
	if isURL {
		server, path, _ := strings.Cut(rest, "/")
		_, query, _ := strings.Cut(rest, "?")
		if strings.Count(server, "@") > 1 || strings.Contains(path, "@") {
			return nil, errAt
		}
		if host := server[strings.Index(server, "@")+1:]; (host == "" || host[0] == '?') && !strings.Contains("&"+query, "&host=") {
			return nil, errForm // the driver would try this machine
		}
	} else if strings.Contains(s, "://") || !strings.Contains(s, "host") || !strings.Contains(s, "=") {
		return nil, errForm
	}
	c, err := pgxpool.ParseConfig(s)
	if err != nil {
		if file, ok := errors.AsType[*fs.PathError](err); ok {
			return nil, fmt.Errorf("names a file that cannot be read: %w", file)
		}
		return nil, errRead
	}
	hosts := []string{c.ConnConfig.Host}
	for _, f := range c.ConnConfig.Fallbacks {
		hosts = append(hosts, f.Host)
	}
	if slices.ContainsFunc(hosts, func(h string) bool { return !hostName.MatchString(h) }) {
		return nil, errHost
	}
	for name := range c.ConnConfig.RuntimeParams {
		if !slices.Contains(serverSettings, strings.ToLower(name)) {
			return nil, errOption
		}
	}
	return c, nil
}
