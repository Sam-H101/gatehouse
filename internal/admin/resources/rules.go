package resources

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/ssh"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/pathspec"
)

const (
	defaultPage = 50
	maxPage     = 200

	maxSearch      = 200
	maxName        = 200
	maxDescription = 2000
	maxURL         = 2048
	maxCA          = 32 << 10
	maxCredential  = 16 << 10
	maxHostKey     = 16 << 10
	maxNetworks    = 50

	maxSpace     = 1 << 40 // of a workspace or a mirror
	maxFileCount = 1_000_000
	maxTrashDays = 3650
	maxSyncEvery = 10_080 // minutes: a week
)

// slugRule is that of the tables.
var slugRule = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

var badPlace = invalid("after", "this is not the end of a page of this list")

func invalid(field, format string, args ...any) *core.Error {
	return &core.Error{Kind: core.Invalid, Field: field, Message: fmt.Sprintf(format, args...)}
}

func badSlug() error {
	return invalid("slug", "has small letters, digits and hyphens, begins with a letter and has at most 63 characters")
}

func changedMeanwhile(context.Context, pgx.Tx) (any, error) {
	return nil, core.Errorf(core.Conflict, "your rights have just changed; try again")
}

func listing(l admin.Listing) (search string, limit int, err error) {
	search = strings.TrimSpace(l.Search)
	if utf8.RuneCountInString(search) > maxSearch || !utf8.ValidString(search) || strings.ContainsFunc(search, unicode.IsControl) {
		return "", 0, invalid("search", "search for a text of at most %d characters", maxSearch)
	}
	if l.After != "" && !slugRule.MatchString(l.After) {
		return "", 0, badPlace
	}
	return search, pageSize(l.Limit), nil
}

func pageSize(limit int) int {
	if limit <= 0 {
		return defaultPage
	}
	return min(limit, maxPage)
}

// unseen reports characters that a person does not see on the page. Names and descriptions go to models, and somebody could hide instructions in
// them. The two joiners are needed to write some languages.
func unseen(r rune) bool {
	return unicode.IsControl(r) || r != '\u200c' && r != '\u200d' &&
		(unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs, unicode.Other_Default_Ignorable_Code_Point) || r == '\u2800')
}

// describe checks the name and the description.
func describe(name, description *string) error {
	*name, *description = strings.TrimSpace(*name), strings.TrimSpace(strings.ReplaceAll(*description, "\r\n", "\n"))
	switch {
	case *name == "":
		return invalid("name", "is missing")
	case !utf8.ValidString(*name) || strings.ContainsFunc(*name, unseen):
		return invalid("name", "must not have line breaks or invisible characters")
	case utf8.RuneCountInString(*name) > maxName:
		return invalid("name", "can have at most %d characters", maxName)
	case !utf8.ValidString(*description) || strings.ContainsFunc(*description, func(r rune) bool { return r != '\n' && r != '\t' && unseen(r) }):
		return invalid("description", "must not have invisible characters")
	case utf8.RuneCountInString(*description) > maxDescription:
		return invalid("description", "can have at most %d characters", maxDescription)
	}
	return nil
}

// between checks a number of an edit. In a new thing, zero stands for the default.
func between[T int | int64](field string, v *T, least, most, standard T, fresh bool) error {
	if *v == 0 && fresh {
		*v = standard
	}
	if *v < least || *v > most {
		return invalid(field, "has to be from %d to %d", least, most)
	}
	return nil
}

// size is between for bytes. People read "from 1 MiB to 1 TiB".
func size(field string, v *int64, least, standard int64, fresh bool) error {
	err := between(field, v, least, maxSpace, standard, fresh)
	if err != nil {
		least, unit := least>>10, "KiB"
		if least >= 1<<10 {
			least, unit = least>>10, "MiB"
		}
		err = invalid(field, "has to be from %d %s to %d TiB", least, unit, int64(maxSpace)>>40)
	}
	return err
}

func cleanWorkspace(e *admin.WorkspaceEdit, fresh bool) error {
	usual := admin.NewWorkspace()
	if err := describe(&e.Name, &e.Description); err != nil {
		return err
	}
	if err := errors.Join(
		size("max_bytes", &e.MaxBytes, 1<<20, usual.MaxBytes, fresh),
		between("max_files", &e.MaxFiles, 1, maxFileCount, usual.MaxFiles, fresh),
		size("max_file_size", &e.MaxFileSize, 1<<10, usual.MaxFileSize, fresh),
		between("trash_days", &e.TrashDays, 1, maxTrashDays, usual.TrashDays, fresh),
	); err != nil {
		return first(err)
	}
	if e.MaxFileSize > e.MaxBytes {
		return invalid("max_file_size", "one file cannot be larger than all files together may be")
	}
	if e.Deny == nil && fresh {
		e.Deny = usual.Deny
	}
	deny := make([]string, 0, len(e.Deny))
	for _, d := range e.Deny {
		if d = strings.TrimSpace(d); d != "" && !slices.Contains(deny, d) {
			deny = append(deny, d)
		}
	}
	if e.Deny = deny; len(deny) > 0 {
		if _, err := pathspec.CompileSet("deny", deny); err != nil {
			return err
		}
	}
	return nil
}

// first is the first of some joined errors. A form marks one field after the other, and an answer names one.
func first(err error) error {
	if list, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // it is the joined one itself
		return list.Unwrap()[0]
	}
	return err
}

func cleanRepository(e *admin.RepositoryEdit, opened *httpx.Opened, fresh bool) error {
	usual := admin.NewRepository()
	if err := describe(&e.Name, &e.Description); err != nil {
		return err
	}
	if e.Auth == "" {
		e.Auth = usual.Auth
	}
	if e.Credential != nil && e.Credential.Reveal() == "" { // a field that somebody left empty
		e.Credential = nil
	}
	e.URL, e.Username = strings.TrimSpace(e.URL), strings.TrimSpace(e.Username)
	e.HostKey, e.CA = strings.TrimSpace(e.HostKey), strings.TrimSpace(strings.ReplaceAll(e.CA, "\r\n", "\n"))
	if !slices.Contains([]admin.RepositoryAuth{admin.RepositoryPublic, admin.RepositoryBasic, admin.RepositoryKey}, e.Auth) {
		return invalid("auth", "has to be none, basic or ssh_key")
	}
	u, err := address(e.URL)
	if err != nil {
		return err
	}
	if err := signIn(e, u); err != nil {
		return err
	}
	e.URL = u.String()
	if e.Networks, err = networks(e.Networks, opened); err != nil {
		return err
	}
	return first(errors.Join(
		between("sync_minutes", &e.SyncMinutes, 1, maxSyncEvery, usual.SyncMinutes, fresh),
		size("max_bytes", &e.MaxBytes, 1<<20, usual.MaxBytes, fresh),
	))
}

const looksLike = "has to look like https://git.example.com/team/project.git or ssh://git@git.example.com/team/project.git"

// short is the form that git and the pages of Git hosts show for ssh: git@git.example.com:team/project.git
var short = regexp.MustCompile(`^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+):([^/].*)$`)

// address reads the address of a repository.
func address(s string) (*url.URL, error) {
	bad := func(format string, args ...any) (*url.URL, error) { return nil, invalid("url", format, args...) }
	switch {
	case s == "":
		return bad("is missing")
	case len(s) > maxURL:
		return bad("can have at most %d characters", maxURL)
	case strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == '\\' }):
		return bad("must not have spaces or special characters; %s", looksLike)
	}
	if m := short.FindStringSubmatch(s); m != nil {
		return bad("write it as ssh://%s@%s/%s", m[1], m[2], m[3])
	}
	u, err := url.Parse(s)
	if err != nil { // its text would quote the address, and there can be a password in it
		return bad(looksLike)
	}
	_, password := u.User.Password()
	port, portErr := strconv.Atoi(u.Port())
	switch {
	case u.Scheme == "https" && u.User != nil, password:
		return bad("must not contain a name or a password: they have fields of their own")
	case u.Scheme == "http":
		return bad("has to begin with https://: over http, anybody on the way could change the code")
	case u.Scheme != "https" && u.Scheme != "ssh", u.Hostname() == "", strings.Trim(u.Path, "/") == "":
		return bad(looksLike)
	case u.RawQuery != "" || u.ForceQuery || strings.Contains(s, "#"):
		return bad("must not have a part behind ? or #")
	case u.Port() != "" && (portErr != nil || port < 1 || port > 65535), strings.HasSuffix(u.Host, ":"):
		return bad("has a wrong port")
	case slices.ContainsFunc(strings.Split(u.Path, "/"), func(part string) bool { return part == "." || part == ".." }):
		return bad("must not contain . or .. between slashes")
	}
	u.Host = strings.ToLower(u.Host)
	return u, nil
}

// signIn checks what belongs to the way of signing in, and empties what does not.
func signIn(e *admin.RepositoryEdit, u *url.URL) error {
	if utf8.RuneCountInString(e.Username) > maxName || strings.ContainsFunc(e.Username, func(r rune) bool { return unseen(r) || r == ':' }) {
		return invalid("username", "must not have a colon or invisible characters, and at most %d characters", maxName)
	}
	overSSH := u.Scheme == "ssh"
	if overSSH != (e.Auth == admin.RepositoryKey) {
		if overSSH {
			return invalid("auth", "an address with ssh:// needs a private key")
		}
		return invalid("auth", "a private key works with an address that begins with ssh://")
	}
	if overSSH {
		if in := u.User.Username(); in != "" {
			if e.Username != "" && e.Username != in {
				return invalid("username", "is not the name in the address; leave one of them out")
			}
			e.Username, u.User = in, nil
		}
		e.CA = ""
		return errors.Join(hostKeys(&e.HostKey), privateKey(e.Credential))
	}
	e.HostKey = ""
	if e.Auth == admin.RepositoryPublic {
		if e.Credential != nil {
			return invalid("credential", "a public repository needs none; choose how to sign in")
		}
		e.Username = ""
	} else if e.Credential != nil {
		if c := e.Credential.Reveal(); len(c) > maxCredential || !utf8.ValidString(c) || strings.ContainsFunc(c, unicode.IsControl) {
			return invalid("credential", "must be one line of at most %d characters", maxCredential)
		}
	}
	return authorities(&e.CA)
}

// hostKeys brings the keys of an ssh host into the form "ssh-ed25519 AAAA...", one in a line. ssh-keyscan and known_hosts have the name of the host in
// front, which is taken off.
func hostKeys(s *string) error {
	const how = "the key of the host is needed, so that nobody can pretend to be it. It looks like \"ssh-ed25519 AAAA...\"; the Git host shows it on its pages"
	if len(*s) > maxHostKey {
		return invalid("host_key", "is too long")
	}
	var out []string
	for line := range strings.Lines(*s) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(options) > 0 { // options: what stands in front was read as some
			if _, rest, ok := strings.Cut(line, " "); ok {
				key, _, options, _, err = ssh.ParseAuthorizedKey([]byte(rest))
			}
		}
		if err != nil || len(options) > 0 {
			return invalid("host_key", how)
		}
		if one := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))); !slices.Contains(out, one) {
			out = append(out, one)
		}
	}
	if len(out) == 0 {
		return invalid("host_key", how)
	}
	*s = strings.Join(out, "\n")
	return nil
}

func privateKey(c *admin.Secret) error {
	if c == nil {
		return nil
	}
	key := strings.TrimSpace(strings.ReplaceAll(c.Reveal(), "\r\n", "\n")) + "\n"
	if len(key) > maxCredential {
		return invalid("credential", "is too long for a private key")
	}
	_, err := ssh.ParsePrivateKey([]byte(key))
	if _, locked := errors.AsType[*ssh.PassphraseMissingError](err); locked {
		return invalid("credential", "this key has a passphrase. Make a key without one that is for this repository only and may only read")
	}
	if err != nil { // its text could quote the key
		return invalid("credential", "has to be a private key, from the line with BEGIN to the line with END. This is none, or a public one")
	}
	*c = admin.NewSecret(key)
	return nil
}

func authorities(s *string) error {
	if *s == "" {
		return nil
	}
	const how = "has to hold certificates only, from the line BEGIN CERTIFICATE to the line END CERTIFICATE"
	if len(*s) > maxCA {
		return invalid("ca", "can have at most %d KiB", maxCA>>10)
	}
	for rest := []byte(*s); len(strings.TrimSpace(string(rest))) > 0; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil || b.Type != "CERTIFICATE" {
			return invalid("ca", how)
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return invalid("ca", how)
		}
	}
	*s += "\n"
	return nil
}

func networks(list []netip.Prefix, opened *httpx.Opened) ([]netip.Prefix, error) {
	out := []netip.Prefix{}
	for _, n := range list {
		if !n.IsValid() || n != n.Masked() {
			return nil, invalid("networks", "has to be a list of networks such as 192.0.2.0/24, without bits behind the mask")
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) > maxNetworks {
		return nil, invalid("networks", "can have at most %d networks", maxNetworks)
	}
	if _, err := httpx.NewGuard(out); err != nil {
		return nil, invalid("networks", "%s", strings.TrimPrefix(err.Error(), "allowed networks: "))
	}
	if err := opened.Check(out); err != nil {
		return nil, invalid("networks", "%s", err)
	}
	return out, nil
}

// taken explains the one constraint that a new thing can break and nobody can check before.
func taken(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" { // unique_violation
		e := core.Errorf(core.Conflict, "this short name is in use already").Because(err)
		e.Field = "slug"
		return e
	}
	return err
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}
