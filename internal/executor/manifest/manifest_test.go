package manifest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/v2"
	"strings"
	"testing"
)

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, private
}

func TestVerify(t *testing.T) {
	const source = "def main(input):\n  return 1\n"
	modules := map[string]string{"a.star": "a = 1", "b.star": "b = 2"}
	pub, private := key(t)
	other, _ := key(t)
	keys := Keys{"k1": other, "k2": pub}
	good := func(change func(map[string]any)) (manifest, signature []byte) {
		b, err := json.Marshal(New(source, modules, []string{"files.read", "files.list", "files.read"}))
		if err != nil {
			t.Fatal(err)
		}
		var all map[string]any
		if err := json.Unmarshal(b, &all); err != nil {
			t.Fatal(err)
		}
		change(all)
		if b, err = json.Marshal(all); err != nil {
			t.Fatal(err)
		}
		s, err := Sign(private, b)
		if err != nil {
			t.Fatal(err)
		}
		return b, s
	}
	m, s := good(func(all map[string]any) { all["description"] = "for the code store" })
	got, err := keys.Verify(m, s, "k2", source, modules)
	if err != nil || strings.Join(got.Functions, " ") != "files.list files.read" {
		t.Fatal(got, err)
	}

	sign := func(text string) []byte {
		b, err := Sign(private, []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	raw := ed25519.Sign(private, m) // the same key, without the domain
	bit := append([]byte{}, m...)
	bit[len(bit)-2] ^= 1
	double := strings.Replace(string(m), "{", `{"functions":["http.get"],`, 1)
	runtime, runtimeSig := good(func(all map[string]any) { all["runtime"] = "wasm/1" })
	for name, c := range map[string]struct {
		manifest, signature []byte
		key, source         string
		modules             map[string]string
		want                string
	}{
		"no signature":        {manifest: m, key: "k2", want: "not signed"},
		"unknown key":         {manifest: m, signature: s, key: "k3", want: "the key k3"},
		"strange key":         {manifest: m, signature: s, key: "k\n3", want: "a key that is not"},
		"another key":         {manifest: m, signature: s, key: "k1", want: "does not fit"},
		"changed manifest":    {manifest: bit, signature: s, key: "k2", want: "does not fit"},
		"other domain":        {manifest: m, signature: raw, key: "k2", want: "does not fit"},
		"short signature":     {manifest: m, signature: s[:63], key: "k2", want: "does not fit"},
		"changed source":      {manifest: m, signature: s, key: "k2", source: source + " ", want: "program is not"},
		"changed module":      {manifest: m, signature: s, key: "k2", modules: map[string]string{"a.star": "a = 2", "b.star": "b = 2"}, want: "modules are not"},
		"missing module":      {manifest: m, signature: s, key: "k2", modules: map[string]string{"a.star": "a = 1"}, want: "modules are not"},
		"added module":        {manifest: m, signature: s, key: "k2", modules: map[string]string{"a.star": "a = 1", "b.star": "b = 2", "c": ""}, want: "modules are not"},
		"swapped modules":     {manifest: m, signature: s, key: "k2", modules: map[string]string{"a.star": "b = 2", "b.star": "a = 1"}, want: "modules are not"},
		"not JSON":            {manifest: []byte("x"), signature: sign("x"), key: "k2", want: "cannot be read"},
		"a member twice":      {manifest: []byte(double), signature: sign(double), key: "k2", want: "cannot be read"},
		"runtime":             {manifest: runtime, signature: runtimeSig, key: "k2", want: "runtime"},
		"nothing but a brace": {manifest: []byte("{}"), signature: sign("{}"), key: "k2", want: "runtime"},
	} {
		t.Run(name, func(t *testing.T) {
			if c.source == "" {
				c.source = source
			}
			if c.modules == nil {
				c.modules = modules
			}
			_, err := keys.Verify(c.manifest, c.signature, c.key, c.source, c.modules)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Error(err)
			}
		})
	}
}

func TestSignRefuses(t *testing.T) {
	_, private := key(t)
	if _, err := Sign(private, make([]byte, MaxSize+1)); err == nil {
		t.Error("too large")
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(k, []byte("{}")); err == nil {
		t.Error("another kind of key")
	}
}
