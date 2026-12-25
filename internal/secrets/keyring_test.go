package secrets

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func key(id string, fill byte) Key { return Key{ID: id, Key: bytes.Repeat([]byte{fill}, 32)} }

func ring(t testing.TB, keys ...Key) *Keyring {
	t.Helper()
	r, err := NewKeyring(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSealAndOpen(t *testing.T) {
	ctx := t.Context()
	r := ring(t, key("k1", 1))
	for _, v := range [][]byte{nil, {}, []byte("x"), []byte("a password"), bytes.Repeat([]byte("long "), 100_000)} {
		s, err := r.Seal(ctx, "tools.secrets/1", v)
		if err != nil {
			t.Fatal(err)
		}
		if len(v) > 4 && bytes.Contains(s, v) {
			t.Error("the value is readable")
		}
		got, err := r.Open(ctx, "tools.secrets/1", s)
		if err != nil || !bytes.Equal(got, v) {
			t.Errorf("%d bytes: %v", len(v), err)
		}
	}
	if _, err := r.Seal(ctx, "x", make([]byte, MaxValue+1)); err == nil {
		t.Error("a value above the limit was sealed")
	}
}

// Whoever can write to the database must not be able to use a value anywhere but where it was put.
func TestLabelBindsTheValueToItsPlace(t *testing.T) {
	r := ring(t, key("k1", 1))
	s, err := r.Seal(t.Context(), "tools.secrets/1", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"tools.secrets/2", "", "tools.secrets/1 ", "Tools.secrets/1", "ools.secrets/1", "k1tools.secrets/1"} {
		if _, err := r.Open(t.Context(), label, s); !errors.Is(err, ErrOpen) {
			t.Errorf("opened as %q: %v", label, err)
		}
		if _, _, err := r.Rewrap(t.Context(), label, s); !errors.Is(err, ErrOpen) {
			t.Errorf("rewrapped as %q: %v", label, err)
		}
	}
}

// Every single changed bit and every length must be refused.
func TestDamagedValues(t *testing.T) {
	ctx := t.Context()
	r := ring(t, key("k1", 1), key("k2", 2))
	s, err := r.Seal(ctx, "l", []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range len(s) * 8 {
		b := bytes.Clone(s)
		b[i/8] ^= 1 << (i % 8)
		if _, err := r.Open(ctx, "l", b); err == nil {
			t.Errorf("opened with bit %d changed", i)
		}
	}
	for n := range len(s) {
		if _, err := r.Open(ctx, "l", s[:n]); err == nil {
			t.Errorf("opened after a cut to %d bytes", n)
		}
	}
	if _, err := r.Open(ctx, "l", append(bytes.Clone(s), 0)); err == nil {
		t.Error("opened with one more byte")
	}
	// Two halves of two good values with the same label.
	other, err := r.Seal(ctx, "l", []byte("other"))
	if err != nil {
		t.Fatal(err)
	}
	cut := len(s) - len("value") - overhead
	if _, err := r.Open(ctx, "l", append(bytes.Clone(s[:cut]), other[cut:]...)); !errors.Is(err, ErrOpen) {
		t.Errorf("opened a value under another data key: %v", err)
	}
}

func TestMasterKeyRotation(t *testing.T) {
	ctx := t.Context()
	old, both, after := ring(t, key("old", 1)), ring(t, key("new", 2), key("old", 1)), ring(t, key("new", 2))
	s, err := old.Seal(ctx, "l", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := both.Open(ctx, "l", s); err != nil || string(v) != "v" {
		t.Fatalf("the old key no longer opens: %v", err)
	}
	if _, err := after.Open(ctx, "l", s); err == nil || !strings.Contains(err.Error(), `"old"`) {
		t.Errorf("the error must name the missing key: %v", err)
	}
	if fresh, _ := both.Seal(ctx, "l", []byte("v")); !bytes.Contains(fresh, []byte("new")) {
		t.Error("the first key must seal")
	}
	moved, changed, err := both.Rewrap(ctx, "l", s)
	if err != nil || !changed {
		t.Fatalf("rewrap: %v %v", changed, err)
	}
	if v, err := after.Open(ctx, "l", moved); err != nil || string(v) != "v" {
		t.Errorf("after the change: %v", err)
	}
	if again, changed, err := both.Rewrap(ctx, "l", moved); err != nil || changed || !bytes.Equal(again, moved) {
		t.Errorf("a second rewrap did something: %v %v", changed, err)
	}

	// A damaged value must be found while the old key still exists, also when its data key is fine.
	bad := bytes.Clone(s)
	bad[len(bad)-1] ^= 1
	if _, _, err := both.Rewrap(ctx, "l", bad); !errors.Is(err, ErrOpen) {
		t.Errorf("rewrapped a damaged value: %v", err)
	}
	// The same id with other key material is a mistake that must not pass.
	if _, err := ring(t, key("old", 9)).Open(ctx, "l", s); !errors.Is(err, ErrOpen) {
		t.Errorf("opened with a wrong key: %v", err)
	}
}

// Nothing in two sealed values of the same text may repeat, except the readable head.
func TestNothingRepeats(t *testing.T) {
	r := ring(t, key("k1", 1))
	salts, wraps, values := map[string]bool{}, map[string]bool{}, map[string]bool{}
	const n = 5000
	for range n {
		s, err := r.Seal(t.Context(), "l", []byte("same"))
		if err != nil {
			t.Fatal(err)
		}
		_, rest, err := split(s)
		if err != nil {
			t.Fatal(err)
		}
		salts[string(rest[:saltSize])] = true
		wraps[string(rest[saltSize:saltSize+wrappedLen])] = true
		values[string(rest[saltSize+wrappedLen:])] = true
	}
	if len(salts) != n || len(wraps) != n || len(values) != n {
		t.Errorf("of %d: %d salts, %d wrapped keys, %d values", n, len(salts), len(wraps), len(values))
	}
}

func TestWrongKeys(t *testing.T) {
	for name, keys := range map[string][]Key{
		"none": nil, "no id": {key("", 1)}, "long id": {key(strings.Repeat("a", 65), 1)}, "short": {{ID: "a", Key: make([]byte, 16)}},
		"long": {{ID: "a", Key: make([]byte, 33)}}, "zeros": {key("a", 0)}, "same id": {key("a", 1), key("a", 2)},
	} {
		if _, err := NewKeyring(keys...); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "\x01\x01") {
			t.Errorf("%s: the error shows the key", name)
		}
	}
}

// Changing the buffer that a key came from must not change the ring.
func TestKeyringCopiesKeys(t *testing.T) {
	k := key("a", 1)
	r := ring(t, k)
	s, _ := r.Seal(t.Context(), "l", []byte("v"))
	clear(k.Key)
	if _, err := r.Open(t.Context(), "l", s); err != nil {
		t.Error(err)
	}
}

// Values that this format wrote must open for ever: this one was sealed when the format was made.
func TestOldValueOpens(t *testing.T) {
	const sealed = "01026b31178325ea78854963bb01d70537c80a449224b7854fb86c8efc376c7825b1397958f2d59f566695f90cc50d3d9358a657e7fca820a5d07" +
		"186fc99f6ec3ee32788e299dbdb4f1555b04a58cdaa5a7c00dd2a0c459d00ea9ac8786ff79ca30e5afe9f017a935e71e977125a7922c72a7171e6c3" +
		"832904526f66e9b21d6677df5674881f"
	b, err := hex.DecodeString(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := ring(t, key("k1", 1)).Open(t.Context(), "golden", b); err != nil || string(v) != "format one" {
		t.Errorf("%q, %v", v, err)
	}
}

func FuzzOpen(f *testing.F) {
	r := ring(f, key("k1", 1))
	s, err := r.Seal(context.Background(), "l", []byte("value"))
	if err != nil {
		f.Fatal(err)
	}
	for _, b := range [][]byte{s, nil, {1}, {1, 0}, {1, 255}, {2, 2, 'k', '1'}, s[:len(s)-1]} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if v, err := r.Open(t.Context(), "l", b); err == nil && string(v) != "value" {
			t.Fatalf("opened a value that nobody sealed: %q", v)
		}
		_, _, _ = r.Rewrap(t.Context(), "l", b)
	})
}

func BenchmarkSealAndOpen(b *testing.B) {
	r := ring(b, key("k1", 1))
	for b.Loop() {
		s, err := r.Seal(b.Context(), "l", []byte("a password of usual length"))
		if err != nil {
			b.Fatal(err)
		}
		if _, err := r.Open(b.Context(), "l", s); err != nil {
			b.Fatal(err)
		}
	}
}
