package scan_test

import (
	"encoding/json"
	"math"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"example.com/gatehouse/internal/invoke/scan"
)

// The credentials are put together at run time, so that scanners of the repository do not report this file.
func r(n int, s string) string { return strings.Repeat(s, n/len(s)+1)[:n] }

func pem(kind, line string) string {
	return "-----BEGIN " + kind + "-----" + line + r(64, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC") + line + r(30, "Kj8a") + "=" + line + "-----END " + kind + "-----"
}

func TestMask(t *testing.T) {
	jwt := "eyJ" + r(20, "hbGciOi") + ".eyJ" + r(40, "zdWIiOi") + "." + r(43, "aB3_-x")
	for _, tc := range []struct{ name, in, want string }{
		{"nothing", "just a text about tokens, passwords and keys", ""},
		{"our own token", "token ght_" + r(43, "aB3") + "_0123abcd.", "token [masked: gatehouse token]."},
		{"our own token inside a word", "x=Xght_" + r(43, "aB3") + "_0123abcd", "x=X[masked: gatehouse token]"},
		{"our own token, cut", "ght_" + r(30, "aB3"), "[masked: gatehouse token]"},
		{"an identifier that ends like it", "height_" + r(30, "ofTheBox") + " right_side_of_the_whole_page", ""},
		{"github", "git clone https://ghp_" + r(36, "aB3") + "@example.com", "git clone https://[masked: github token]@example.com"},
		{"github, new form", "github_pat_" + r(82, "aB3_"), "[masked: github token]"},
		{"gitlab", "GITLAB=glpat-" + r(20, "aB3-"), "GITLAB=[masked: gitlab token]"},
		{"slack", "xoxb-" + r(40, "123-"), "[masked: slack token]"},
		{"aws", "id AKIA" + r(16, "ABC2") + " aws_secret_access_key = " + r(40, "aB3/"), "id [masked: aws access key] aws_secret_access_key = [masked: aws secret key]"},
		{"not aws", "AKIA" + r(20, "ABC2"), ""},
		{"google", "key=AIza" + r(35, "aB3_"), "key=[masked: google key]"},
		{"stripe", "sk_live_" + r(24, "aB3"), "[masked: stripe key]"},
		{"model provider", "sk-ant-" + r(40, "aB3-") + " sk-" + r(48, "aB3"), "[masked: model provider key] [masked: model provider key]"},
		{"registry", "npm_" + r(36, "aB3"), "[masked: package registry token]"},
		{"signed token", "cookie " + jwt + ";", "cookie [masked: signed token];"},
		{"header", "Authorization: Bearer " + r(30, "aB3."), "Authorization: Bearer [masked: bearer token]"},
		{"words after bearer", "Bearer authentication-is-described-below", ""},
		{"basic", "Authorization: Basic YWxpY2U6c2VjcmV0", "Authorization: Basic [masked: password]"},
		{"words after basic", "Basic knowledge of Basic Authentication", ""},
		{"password in an address", "postgres://app:s3cr3t-pw@db.example.com:5432/x", "postgres://app:[masked: password]@db.example.com:5432/x"},
		{"placeholder in an address", "postgres://app:${PASSWORD}@db.example.com/x and https://example.com:8080/a@b", ""},
		{"private key", "a\n" + pem("PRIVATE KEY", "\n") + "\nb", "a\n[masked: private key]\nb"},
		{"private key, CRLF", pem("RSA PRIVATE KEY", "\r\n"), "[masked: private key]"},
		{"private key in source code", `key := "` + pem("OPENSSH PRIVATE KEY", `\n`) + `"`, `key := "[masked: private key]"`},
		{"pgp", pem("PGP PRIVATE KEY BLOCK", "\n"), "[masked: private key]"},
		{"private key without an end", "x " + strings.Split(pem("EC PRIVATE KEY", "\n"), "-----END")[0], "x [masked: private key]"},
		{"public key", pem("PUBLIC KEY", "\n"), ""},
		{"a text about keys", "It starts with -----BEGIN PRIVATE KEY----- and ends with -----END PRIVATE KEY-----.", ""},
		{"two keys", pem("PRIVATE KEY", "\n") + "\n" + pem("PRIVATE KEY", "\n"), "[masked: private key]\n[masked: private key]"},
	} {
		got, found := scan.Mask(tc.in)
		want := tc.want
		if want == "" {
			want = tc.in
		}
		if got != want || (found == nil) != (tc.want == "") {
			t.Errorf("%s:\n got %q %v\nwant %q", tc.name, got, found, want)
		}
	}
}

func TestMaskJSON(t *testing.T) {
	token := "ghp_" + r(36, "aB3")
	key, _ := json.Marshal(pem("PRIVATE KEY", "\n"))
	for _, tc := range []struct{ name, in, want string }{
		{"untouched, byte for byte", `{ "n": 9007199254740993, "f": 1.10, "s": "a\/b\u0041" }`, `{ "n": 9007199254740993, "f": 1.10, "s": "a\/b\u0041" }`},
		{"value", `{"n":9007199254740993,"f":1.10,"t":"x ` + token + `"}`, `{"n":9007199254740993,"f":1.10,"t":"x [masked: github token]"}`},
		{"name", `{"` + token + `":[true,null]}`, `{"[masked: github token]":[true,null]}`},
		{"hidden behind an escape", `["\u0067hp_` + r(36, "aB3") + `"]`, `["[masked: github token]"]`},
		{"address with escaped slashes", `["https:\/\/a:s3cr3t@example.com"]`, `["https://a:[masked: password]@example.com"]`},
		{"key", `{"pem":` + string(key) + `}`, `{"pem":"[masked: private key]"}`},
		{"names that become equal", `{"` + token + `":1,"` + token + `x":2}`, ""},
		{"not JSON", `{"a":1`, ""},
		{"duplicate names", `{"a":1,"a":2}`, ""},
		{"two values", `{} {}`, ""},
	} {
		got, _, err := scan.MaskJSON(json.RawMessage(tc.in))
		if string(got) != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%s:\n got %s %v\nwant %s", tc.name, got, err, tc.want)
		}
	}
}

// Text that is full of beginnings must not make the search slow: four times the text takes about four times as long, and not sixteen.
func TestHostileText(t *testing.T) {
	const most = 10 * time.Second // for 1 MiB with the race detector. Without it the slowest takes 30 ms
	for name, unit := range map[string]string{
		"begins":    "-----BEGIN PRIVATE KEY-----",
		"key lines": "-----BEGIN PRIVATE KEY-----" + r(39, "A") + "\n",
		"addresses": "://",
		"colons":    "://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:",
		"jwt":       "eyJ",
		"jwt parts": " eyJaaaaaaaa.eyJaaaaaaaa",
		"one jwt":   "a",
		"bearer":    "Bearer ",
		"plain":     "The quick brown fox jumps over the lazy dog. ",
	} {
		short, long := r(256<<10, unit), r(1<<20, unit)
		if name == "one jwt" {
			short, long = "eyJ"+short, "eyJ"+long
		}
		growth, took := math.Inf(1), time.Duration(math.MaxInt64)
		for try := 0; try < 5 && (growth > 8 || took > most); try++ { // something else can disturb one measurement, but not every one
			d := cost(long)
			growth, took = min(growth, float64(d)/float64(cost(short))), min(took, d)
		}
		t.Logf("%-10s %v, %.1f times as long as a quarter of it", name, took, growth)
		if growth > 8 || took > most {
			t.Errorf("%s took %v, %.1f times as long as a quarter of it", name, took, growth)
		}
	}
}

// cost is the processor time of a search. The time on the clock would depend on what else the machine does.
func cost(text string) time.Duration {
	used := func() time.Duration {
		var u syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	start := used()
	scan.Mask(text)
	return used() - start
}

func FuzzMask(f *testing.F) {
	f.Add("ght_" + r(43, "aB3") + "_0123abcd " + pem("PRIVATE KEY", "\n"))
	f.Add("https://a:b1c@example.com Bearer " + r(30, "a1"))
	f.Fuzz(func(t *testing.T, s string) {
		got, found := scan.Mask(s)
		if found == nil && got != s {
			t.Fatal("changed without a finding")
		}
		if utf8.ValidString(s) && !utf8.ValidString(got) {
			t.Fatal("a character was cut in half")
		}
		again, _ := scan.Mask(got)
		if strings.Count(again, "[masked: private key]") > strings.Count(got, "[masked: private key]") {
			t.Fatalf("a key survived the first pass: %q", got)
		}
		quoted, err := json.Marshal(strings.ToValidUTF8(s, "?"))
		if err != nil {
			t.Skip()
		}
		masked, _, err := scan.MaskJSON(quoted)
		if err != nil || !json.Valid(masked) {
			t.Fatalf("%s: %v", masked, err)
		}
	})
}
