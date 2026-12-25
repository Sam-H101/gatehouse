package pgaddr

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const canary = "S3CRETcanary"

func TestParse(t *testing.T) {
	for address, want := range map[string][3]string{ // host, user, password
		"postgres://u:p@db.example.com:5432/gatehouse?sslmode=verify-full":                {"db.example.com", "u", "p"},
		"postgresql://u@db.example.com/x":                                                 {"db.example.com", "u", ""},
		"postgres://u:a=b@db.example.com/x":                                               {"db.example.com", "u", "a=b"},
		"postgres://u:a%40b%2Fc%3Fd%23e%25f@db.example.com/x":                             {"db.example.com", "u", "a@b/c?d#e%f"},
		"postgres://u:p@[2001:db8::1]:5432/x":                                             {"2001:db8::1", "u", "p"},
		"postgres://u:p@Db_1,db-2:6432/x?target_session_attrs=read-write":                 {"Db_1", "u", "p"},
		"postgres:///gatehouse?host=/run/postgresql&user=u":                               {"/run/postgresql", "u", ""},
		"postgres://u:p@h/x?pool_max_conns=7&application_name=me&options=-c%20jit%3Doff":  {"h", "u", "p"},
		"postgres://u:p@h/x?search_path=a&TimeZone=UTC&statement_timeout=5000":            {"h", "u", "p"},
		"host=/run/postgresql user=u dbname=gatehouse":                                    {"/run/postgresql", "u", ""},
		"host = db.example.com user=u password='it\\'s @ secret' dbname=x sslmode=prefer": {"db.example.com", "u", "it's @ secret"},
	} {
		c, err := Parse(address)
		if err != nil {
			t.Errorf("%s: %v", address, err)
			continue
		}
		if got := [3]string{c.ConnConfig.Host, c.ConnConfig.User, c.ConnConfig.Password}; got != want {
			t.Errorf("%s: %q", address, got)
		}
	}
}

// Every way to write a password wrong that came to mind. The address is refused and the answer does not hold a part of it.
func TestMistakes(t *testing.T) {
	for name, address := range map[string]string{
		"nothing":                       "",
		"no scheme":                     "u:" + canary + "@db.example.com/x",
		"another scheme":                "mysql://u:" + canary + "@db.example.com/x",
		"only the password":             canary,
		"no host":                       "postgres://u:" + canary + "@/x",
		"no host and no path":           "postgres://",
		"@ in the password":             "postgres://u:a@" + canary + "@db.example.com/x",
		"@ and / in the password":       "postgres://u:a@" + canary + "/b@db.example.com/x",
		"/ after digits":                "postgres://u:12/" + canary + "@db.example.com/x",
		"/ and ? after digits":          "postgres://u:12/" + canary + "?a=b@db.example.com/x",
		"/ in the password":             "postgres://u:a/" + canary + "@db.example.com/x",
		"percent":                       "postgres://u:%zz" + canary + "@db.example.com/x",
		"space":                         "postgres://u:a " + canary + "@db.example.com/x",
		"password as the port":          "postgres://db.example.com:" + canary + "/x",
		"@ behind the first host":       "postgres://u:p@h1," + canary + "@h2/x",
		"& in the password":             "postgres://db.example.com/x?user=u&password=a&" + canary + "=b",
		"wrong sslmode":                 "postgres://u:" + canary + "@h/x?sslmode=nope",
		"pool setting":                  "postgres://u:p@h/x?pool_max_conns=" + canary,
		"list, space in the password":   "host=h user=u password=ab " + canary + " port=1",
		"list, space and =":             "host=h user=u password=ab " + canary + "=1",
		"list, no end of the quotes":    "host=h user=u password='ab " + canary + " port=1",
		"list, quote inside":            "host=h user=u password='a'" + canary + "=x' port=1",
		"list, wrong port":              "host=h user=u password=" + canary + " port=x",
		"list, password as the host":    "host='a " + canary + "' user=u",
		"list, unknown name":            "host=h user=u " + canary + "=x",
		"list, unknown name, lowercase": "host=h user=u passwd=" + canary,
	} {
		c, err := Parse(address)
		if err == nil {
			t.Errorf("%s: accepted with host %q, database %q, options %v", name, c.ConnConfig.Host, c.ConnConfig.Database, c.ConnConfig.RuntimeParams)
		} else if strings.Contains(err.Error(), canary) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMissingCertificate(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ca.pem")
	_, err := Parse("postgres://u:" + canary + "@h/x?sslmode=verify-full&sslrootcert=" + file)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), file) || strings.Contains(err.Error(), canary) {
		t.Error(err)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"p", "a@b", "a/b", "1/b", "a?b", "1#b", "a b", "a' b=c", "%zz", "a,b@c", "[", "\\"} {
		f.Add(s)
	}
	// Whatever a password looks like: either the address is refused without a word about it, or all of it is the password.
	f.Fuzz(func(t *testing.T, s string) {
		secret := s + canary + s
		for _, address := range []string{"postgres://u:" + secret + "@db.example.com:5432/x", "host=db.example.com user=u dbname=x password=" + secret} {
			c, err := Parse(address)
			if err != nil {
				if strings.Contains(err.Error(), canary) {
					t.Fatalf("%q: %v", address, err)
				}
				continue
			}
			shown := []string{c.ConnConfig.Host, c.ConnConfig.User, c.ConnConfig.Database}
			for _, h := range c.ConnConfig.Fallbacks {
				shown = append(shown, h.Host)
			}
			for name := range c.ConnConfig.RuntimeParams {
				shown = append(shown, name)
			}
			if strings.Contains(strings.Join(shown, " "), canary) {
				t.Fatalf("%q: a part of the password is in %q", address, shown)
			}
		}
	})
}
