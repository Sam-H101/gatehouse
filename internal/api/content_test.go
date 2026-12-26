package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// files is a table with one upload and one download. The names of its service methods stand for others.
type files struct {
	got   string
	size  int64
	send  func(begin func(string) io.Writer) error
	ops   []operation
	serve http.Handler
	api   *API
}

func newFiles(t *testing.T) *files {
	t.Helper()
	f := &files{}
	type at struct {
		Path string `query:"path" required:"true" doc:"The file."`
	}
	f.ops = []operation{
		act(about{
			at: "PUT /content", id: "testUpload", tag: "People", calls: "People.User", summary: "Upload", maxBody: 100, within: time.Minute, bodyWithin: 30 * time.Second,
		}, func(_ context.Context, _ caller, in *struct {
			at
			Content content
		},
		) error {
			b, err := io.ReadAll(in.Content)
			f.got, f.size = in.Path+": "+string(b), in.Content.size
			return err
		}),
		act(about{
			at: "POST /documents", id: "testImport", tag: "People", calls: "People.Users", summary: "Import", maxBody: 100, within: time.Minute,
		}, func(_ context.Context, _ caller, in *struct {
			Content content `types:"application/json application/yaml"`
		},
		) error {
			return nil
		}),
		download(about{at: "GET /content", id: "testDownload", tag: "People", calls: "People.Group", summary: "Download", answer: "The file."},
			func(_ context.Context, _ caller, _ *at, begin func(string) io.Writer) error { return f.send(begin) }),
	}
	w := newWorld(t)
	var err error
	if f.api, err = build(w.api.o, slices.Concat(operations(), f.ops)); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	f.api.Routes(mux.Handle)
	f.serve = httpx.Front(httpx.FrontOptions{Log: slog.New(slog.DiscardHandler)})(httpx.Routes(mux))
	return f
}

func (f *files) do(t *testing.T, method, address string, body io.Reader, kind string) (*http.Response, string, error) {
	t.Helper()
	server := httptest.NewServer(f.serve)
	defer server.Close()
	r, err := http.NewRequestWithContext(t.Context(), method, server.URL+Prefix+address, body)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer script")
	if kind != "" {
		r.Header.Set("Content-Type", kind)
	}
	res, err := server.Client().Do(r)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return res, string(b), err
}

func TestUploadOfContent(t *testing.T) {
	const binary = "application/octet-stream"
	unknown := io.MultiReader(strings.NewReader("abc")) // a type whose length net/http does not know
	for name, tt := range map[string]struct {
		address string
		body    io.Reader
		kind    string
		status  int
		field   string
		got     string
		size    int64
	}{
		"a file":            {"/content?path=a/b.txt", strings.NewReader("abc"), binary, 204, "", "a/b.txt: abc", 3},
		"no JSON needed":    {"/content?path=x", strings.NewReader("{\x00"), binary, 204, "", "x: {\x00", 2},
		"an empty file":     {"/content?path=x", http.NoBody, binary, 204, "", "x: ", 0},
		"of unknown length": {"/content?path=x", unknown, binary, 204, "", "x: abc", -1},
		"too large":         {"/content?path=x", strings.NewReader(strings.Repeat("a", 101)), binary, 413, "", "", 0},
		"too large, unsaid": {"/content?path=x", io.MultiReader(strings.NewReader(strings.Repeat("a", 101))), binary, 413, "", "x: " + strings.Repeat("a", 100), -1},
		"a form":            {"/content?path=x", strings.NewReader("a=b"), "application/x-www-form-urlencoded", 415, "Content-Type", "", 0},
		"no type":           {"/content?path=x", strings.NewReader("abc"), "", 415, "Content-Type", "", 0},
		"no path":           {"/content", strings.NewReader("abc"), binary, 400, "path", "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFiles(t)
			res, body, err := f.do(t, "PUT", tt.address, tt.body, tt.kind)
			if err != nil || res.StatusCode != tt.status || f.got != tt.got || f.size != tt.size {
				t.Fatalf("%v %v\n%s\ngot %q, %d bytes announced", res, err, body, f.got, f.size)
			}
			if tt.status != 204 {
				var p httpx.Problem
				if err := json.Unmarshal([]byte(body), &p); err != nil || p.Field != tt.field {
					t.Errorf("%v %+v", err, p)
				}
			}
		})
	}
	f := newFiles(t)
	for kind, want := range map[string]int{"application/yaml": 204, "application/json; charset=utf-8": 204, binary: 415} {
		if res, body, err := f.do(t, "POST", "/documents", strings.NewReader("{}"), kind); err != nil || res.StatusCode != want {
			t.Errorf("%s: %v %v %s", kind, res, err, body)
		}
	}
}

func TestDownload(t *testing.T) {
	f := newFiles(t)
	write := func(texts ...string) func(func(string) io.Writer) error {
		return func(begin func(string) io.Writer) error {
			w := begin("docs/a \u00e4.html")
			for _, s := range texts {
				if _, err := io.WriteString(w, s); err != nil {
					return err
				}
			}
			return nil
		}
	}
	for _, texts := range [][]string{{"<script>", "alert(1)</script>"}, nil} {
		f.send = write(texts...)
		res, body, err := f.do(t, "GET", "/content?path=x", nil, "")
		if err != nil || res.StatusCode != 200 || body != strings.Join(texts, "") {
			t.Fatalf("%v %v %q", res, err, body)
		}
		h := res.Header
		if h.Get("Content-Type") != "application/octet-stream" || h.Get("Content-Disposition") != "attachment; filename*=utf-8''a%20%C3%A4.html" ||
			h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" {
			t.Errorf("a browser may show it, or keep it: %v", h)
		}
	}
	// Before the first byte, an error is an ordinary answer, also after begin.
	missing := core.Errorf(core.NotFound, "there is no such file")
	for name, send := range map[string]func(func(string) io.Writer) error{
		"before begin": func(func(string) io.Writer) error { return missing },
		"after begin":  func(begin func(string) io.Writer) error { begin("x"); return missing },
	} {
		f.send = send
		if res, body, err := f.do(t, "GET", "/content?path=x", nil, ""); err != nil || res.StatusCode != 404 || res.Header.Get("Content-Disposition") != "" {
			t.Errorf("%s: %v %v %s", name, res, err, body)
		}
	}
	f.send = func(func(string) io.Writer) error { return nil }
	if res, _, err := f.do(t, "GET", "/content?path=x", nil, ""); err != nil || res.StatusCode != 500 {
		t.Errorf("nothing at all: %v %v", res, err)
	}
	f.send = func(begin func(string) io.Writer) error {
		return errors.Join(write("half")(begin), errors.New("the datanode went away"))
	}
	if _, body, err := f.do(t, "GET", "/content?path=x", nil, ""); err == nil {
		t.Errorf("a broken download looks complete: %q", body)
	}
	f.send = write("x")
	if res, _, err := f.do(t, "HEAD", "/content?path=x", nil, ""); err != nil || res.StatusCode != 405 {
		t.Errorf("HEAD: %v %v", res, err)
	}
}

func TestContentInTheDocument(t *testing.T) {
	f := newFiles(t)
	doc, err := openapi3.NewLoader().LoadFromData(f.api.Document())
	if err != nil {
		t.Fatal(err)
	}
	up, down := doc.Paths.Value("/content").Put, doc.Paths.Value("/content").Get
	if up.RequestBody.Value.Content["application/octet-stream"] == nil || up.Responses.Value("413") == nil || up.Responses.Value("415") == nil {
		t.Errorf("the upload is described as %+v", up)
	}
	if down.Responses.Value("200").Value.Content["application/octet-stream"] == nil {
		t.Errorf("the download is described as %+v", down)
	}
	both := doc.Paths.Value("/documents").Post.RequestBody.Value.Content
	if len(both) != 2 || both["application/yaml"] == nil {
		t.Errorf("the document takes %v", both)
	}
}

func TestContentInTheTable(t *testing.T) {
	type in struct{ Content content }
	do := func(ctx, caller, *in) error { return nil }
	good := func() about {
		return about{at: "PUT /content", tag: "People", calls: "People.User", summary: "Upload", maxBody: 1 << 20, within: time.Minute}
	}
	if err := check([]operation{act(good(), do)}); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*about){
		"GET":            func(a *about) { a.at = "GET /content" },
		"DELETE":         func(a *about) { a.at = "DELETE /content" },
		"no size":        func(a *about) { a.maxBody = 0 },
		"no time to run": func(a *about) { a.bodyWithin = time.Minute },
	} {
		a := good()
		spoil(&a)
		if err := check([]operation{act(a, do)}); err == nil || !strings.Contains(err.Error(), "content needs") {
			t.Errorf("%s: %v", name, err)
		}
	}
	twice := act(good(), func(ctx, caller, *struct {
		Content content
		Body    newGroup
	},
	) error {
		return nil
	})
	if err := check([]operation{twice}); err == nil {
		t.Error("a body and content")
	}
}
