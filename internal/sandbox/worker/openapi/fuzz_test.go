package openapi

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/gatehouse/internal/sandbox/wire"
)

func FuzzRead(f *testing.F) {
	files, err := filepath.Glob("testdata/*.*")
	if err != nil {
		f.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, ".golden") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	for _, s := range []string{
		`{"openapi":"3.0.0","paths":{"/a":{"get":{}}}}`, "openapi: 3.1\npaths: {/a/{b}: {post: {requestBody: {content: {text/plain: {}}}}}}", "a: &a [*a]",
		`{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#"}}}}}}}}`,
		`{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/a/b+json":{"schema":{"type":"object"}}}}}}}}`,
		`{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"allOf":[{"$ref":"#/paths/~1a/post/requestBody/content/application~1json/schema"}]}}}}}}}}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, doc []byte) {
		if len(doc) > 64<<10 {
			return
		}
		d, err := Read(doc)
		if err != nil {
			if e, ok := errors.AsType[Error](err); !ok || len(e) == 0 || len(e) > wire.MaxReason || !plain(string(e)) {
				t.Fatalf("%#v", err)
			}
			return
		}
		sound(t, d)
	})
}
