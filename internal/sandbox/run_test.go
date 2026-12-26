package sandbox

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestHonest(t *testing.T) {
	p := newPool(t, 4)
	kept := map[string]jsontext.Value{}
	j := Job{
		Source: Source{
			Main: `
load("lib.star", "double")
def main(input):
    print("hello", input["name"])
    kv.set("k", {"b": b"\x00\xff", "n": 1 << 70, "l": [1.5, None, True]})
    v = kv.get("k")
    v["type"] = type(v["b"])
    v["b"] = len(v["b"])
    return {"d": double(input["n"]), "v": v, "u": "\u00e9\u4e16", "math": math.floor(2.5)}
`,
			Modules: map[string]string{"lib.star": "def double(x):\n    return x * 2\n"},
		},
		Functions: functions, Input: jsontext.Value(`{"name":"alice","n":21}`), Limits: patient,
		Call: func(_ context.Context, f string, args jsontext.Value) (Answer, error) {
			var in [2]jsontext.Value
			var positional []jsontext.Value
			if err := errors.Join(json.Unmarshal(args, &in), json.Unmarshal(in[0], &positional)); err != nil {
				return Answer{}, err
			}
			switch f {
			case "kv.set":
				kept[string(positional[0])] = positional[1]
				return Answer{}, nil
			case "kv.get":
				return Answer{Value: kept[string(positional[0])]}, nil
			}
			return Answer{Refusal: "no grant for this host"}, nil
		},
	}
	r, err := p.Do(t.Context(), j)
	const want = `{"d":42,"v":{"b":2,"n":1180591620717411303424,"l":[1.5,null,true],"type":"bytes"},"u":"é世","math":2}`
	if err != nil || string(r.Output) != want || r.Log != "hello alice\n" || r.Calls != 2 || r.Steps == 0 || r.Took <= 0 {
		t.Fatalf("%+v %v\nwant %s", r, err, want)
	}

	j.Source = Source{Main: "def main(i):\n  return http.get('x', id=1)\n"}
	_, err = p.Do(t.Context(), j)
	if e, ok := errors.AsType[*ProgramError](err); !ok || !strings.Contains(e.Text, "http.get: no grant for this host") || !strings.Contains(e.Text, "tool.star:2:18: in main") {
		t.Errorf("refused: %#v", err)
	}
}

// Every piece of work has a process of its own, so nothing stays.
func TestProcessIsUsedOnce(t *testing.T) {
	p := newPool(t, 1)
	for name, work := range map[string]func() error{
		"run":   func() error { _, err := p.Do(t.Context(), job(one, patient)); return err },
		"error": func() error { _, _ = p.Do(t.Context(), job("x", patient)); return nil },
		"check": func() error { _, err := p.Check(t.Context(), Source{Main: one}); return err },
	} {
		full(t, p)
		c := <-p.idle
		p.idle <- c
		if err := work(); err != nil {
			t.Error(name, err)
		}
		if c.alive() {
			t.Errorf("%s: the process is still there", name)
		}
	}
}

// Empty values are values.
func TestEmptyValues(t *testing.T) {
	p := newPool(t, 1)
	for _, v := range []string{`{}`, `[]`, `""`, `0`, `false`, `null`} {
		j := job("def main(i):\n  x = http.get()\n  return [type(i), type(x), i, x]\n", patient)
		j.Input = jsontext.Value(v)
		j.Call = func(context.Context, string, jsontext.Value) (Answer, error) {
			return Answer{Value: jsontext.Value(v)}, nil
		}
		kind := map[string]string{`{}`: "dict", `[]`: "list", `""`: "string", `0`: "int", `false`: "bool", `null`: "NoneType"}[v]
		if r, err := p.Do(t.Context(), j); err != nil || string(r.Output) != fmt.Sprintf("[%q,%q,%s,%s]", kind, kind, v, v) {
			t.Error(v, string(r.Output), err)
		}
		if r, err := p.Do(t.Context(), job("def main(i):\n  return json.decode('"+v+"')\n", patient)); err != nil || string(r.Output) != v {
			t.Error(v, string(r.Output), err)
		}
	}
}

func TestProgramErrors(t *testing.T) {
	p := newPool(t, 4)
	for name, c := range map[string]struct{ source, input, want string }{
		"undeclared function": {source: "def main(i):\n  return files.write('x')\n", want: "undefined: files"},
		"undeclared member":   {source: "def main(i):\n  return http.post('x')\n", want: "module has no .post"},
		"unknown module":      {source: "load('other.star', 'x')\n", want: `there is no module "other.star"`},
		"file":                {source: "x = open('/etc/passwd')\n", want: "undefined: open"},
		"python":              {source: "import os\n", want: "got import"},
		"while":               {source: "def main(i):\n  while True:\n    pass\n", want: "while loops"},
		"recursion":           {source: "def main(i):\n  return main(i)\n", want: "called recursively"},
		"no main":             {source: "x = 1\n", want: "does not define main(input)"},
		"main is no function": {source: "main = 1\n", want: "does not define main(input)"},
		"set as result":       {source: "def main(i):\n  return set([1])\n", want: "a set cannot leave the program"},
		"key":                 {source: "def main(i):\n  return {1: 2}\n", want: "must be a string"},
		"not a number":        {source: "def main(i):\n  return float('nan')\n", want: "not finite"},
		"long number":         {source: "def main(i):\n  return 1 << 100000\n", want: "too large"},
		"nested":              {source: "def main(i):\n  x = []\n  for _ in range(80):\n    x = [x]\n  return x\n", want: "nested deeper"},
		"fail":                {source: "def main(i):\n  fail('no', i)\n", input: `"way"`, want: "fail: no way"},
		"deep input":          {source: "def main(i):\n  return 1\n", input: strings.Repeat("[", 80) + strings.Repeat("]", 80), want: "nested deeper"},
		"go panic":            {source: "x = list(range(1 << 62))\n", want: "the interpreter gave up"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			j := job(c.source, patient)
			j.Input = jsontext.Value(c.input)
			for { // the cases together are more than there are places
				_, err := p.Do(t.Context(), j)
				if errors.Is(err, ErrBusy) {
					time.Sleep(time.Millisecond)
					continue
				}
				if e, ok := errors.AsType[*ProgramError](err); !ok || !strings.Contains(e.Text, c.want) {
					t.Errorf("%#v", err)
				}
				return
			}
		})
	}
}

// An input that looks like bytes stays what it is: only our own functions give bytes.
func TestInputIsNeverBytes(t *testing.T) {
	p := newPool(t, 1)
	j := job("def main(i):\n  return type(i)\n", patient)
	j.Input = jsontext.Value(`{"$bytes":"AAAA"}`)
	if r, err := p.Do(t.Context(), j); err != nil || string(r.Output) != `"dict"` {
		t.Error(string(r.Output), err)
	}
}

func TestLogIsCut(t *testing.T) {
	p := newPool(t, 1)
	l := patient
	l.Log = 1000
	r, err := p.Do(t.Context(), job("def main(i):\n  for i in range(100):\n    print('é' * 33)\n  return 1\n", l))
	if err != nil || string(r.Output) != "1" || len(r.Log) < 990 || len(r.Log) > 1004 || !strings.HasPrefix(r.Log, strings.Repeat("é", 33)+"\n") {
		t.Errorf("%d bytes, %v", len(r.Log), err)
	}
	l.Log = 0
	if r, err := p.Do(t.Context(), job("def main(i):\n  print(1)\n", l)); err != nil || r.Log != "" {
		t.Errorf("%q %v", r.Log, err)
	}
}

func TestErrorOfACallEndsTheRun(t *testing.T) {
	p := newPool(t, 1)
	gone := errors.New("the caller is gone")
	j := job("def main(i):\n  http.get()\n  http.get()\n", patient)
	j.Call = func(context.Context, string, jsontext.Value) (Answer, error) { return Answer{}, gone }
	if r, err := p.Do(t.Context(), j); !errors.Is(err, gone) || r.Calls != 1 {
		t.Error(r.Calls, err)
	}
	// What we cannot send is our mistake and none of the program.
	j.Call = func(context.Context, string, jsontext.Value) (Answer, error) {
		return Answer{Value: jsontext.Value("not json")}, nil
	}
	if _, err := p.Do(t.Context(), j); !errors.Is(err, ErrMessage) {
		t.Error(err)
	}
	// Too much for a program is something that it can see.
	j.Call = func(context.Context, string, jsontext.Value) (Answer, error) {
		return Answer{Value: jsontext.Value(`"` + strings.Repeat("x", MaxValue) + `"`)}, nil
	}
	if _, err := p.Do(t.Context(), j); err == nil || !strings.Contains(errors.Join(err).Error(), "the program failed") {
		t.Error(err)
	}
}

func TestTooLargeOrders(t *testing.T) {
	p := newPool(t, 1)
	ok := "def main(i):\n  return 1\n"
	j := job(ok, patient)
	j.Input = jsontext.Value(`"` + strings.Repeat("x", MaxValue) + `"`)
	if _, err := p.Do(t.Context(), j); !errors.Is(err, ErrMessage) {
		t.Error("input:", err)
	}
	if _, err := p.Do(t.Context(), job(ok+strings.Repeat("#", 5<<20), patient)); !errors.Is(err, ErrMessage) {
		t.Error("source:", err)
	}
	j.Input = jsontext.Value(`{`)
	if _, err := p.Do(t.Context(), j); !errors.Is(err, ErrMessage) {
		t.Error("no JSON:", err)
	}
	j.Input = jsontext.Value(`"` + strings.Repeat("x", MaxValue-2) + `"`)
	if _, err := p.Do(t.Context(), j); err != nil {
		t.Error("largest input:", err)
	}
	for _, change := range []func(*Limits){
		func(l *Limits) { l.Time = 0 }, func(l *Limits) { l.Steps = 0 }, func(l *Limits) { l.Memory = 0 }, func(l *Limits) { l.Output = 0 },
		func(l *Limits) { l.Memory = 65 << 20 }, func(l *Limits) { l.Output = MaxValue + 1 }, func(l *Limits) { l.Calls = -1 },
	} {
		l := patient
		change(&l)
		if _, err := p.Do(t.Context(), job(ok, l)); err == nil {
			t.Errorf("%+v is taken", l)
		}
	}
}

// A run can have less memory than the process was started with.
func TestMemoryOfOneRun(t *testing.T) {
	p := newPool(t, 2)
	source := "def main(i):\n  return len('a' * (24 << 20))\n"
	if r, err := p.Do(t.Context(), job(source, patient)); err != nil || string(r.Output) != "25165824" {
		t.Error("64 MiB:", string(r.Output), err)
	}
	l := patient
	l.Memory = 16 << 20
	if r, err := p.Do(t.Context(), job(source, l)); !errors.Is(err, ErrMemory) && !errors.Is(err, ErrCrashed) {
		t.Error("16 MiB:", string(r.Output), err)
	}
	if r, err := p.Do(t.Context(), job("def main(i):\n  return len('a' * (2 << 20))\n", l)); err != nil {
		t.Error("16 MiB, little used:", string(r.Output), err)
	}
}

func TestCheck(t *testing.T) {
	p := newPool(t, 1)
	f, err := p.Check(t.Context(), Source{
		Main:    "load('lib.star', 'a', 'b')\ndef main(input):\n  files.read(input)\n  json.encode(1)\n  x.y()\n  return files.write\n",
		Modules: map[string]string{"lib.star": "def a():\n  return http.get(1)\n", "bad.star": "def (\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range f.Functions {
		names = append(names, x.Name)
	}
	if got, want := strings.Join(names, " "), "files.read files.write http.get x.y"; got != want {
		t.Errorf("functions %q, want %q", got, want)
	}
	var got []string
	for _, x := range f.Problems {
		b, _ := json.Marshal(x)
		got = append(got, string(b))
	}
	want := []string{
		`{"File":"tool.star","Line":1,"Column":24,"Text":"the module \"lib.star\" does not define b"}`,
		`{"File":"bad.star","Line":1,"Column":6,"Text":"not an identifier"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("problems\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestCheckFindsProblems(t *testing.T) {
	p := newPool(t, 2)
	long := strings.Repeat("a", 200)
	for name, c := range map[string]struct {
		main    string
		modules map[string]string
		want    string
	}{
		"fine":         {main: "def main(input):\n  return input\n"},
		"default":      {main: "def main(input, more=1):\n  return input\n"},
		"any":          {main: "def main(*args):\n  return 1\n"},
		"another name": {main: "main = lambda x: x\n"},
		"language": {
			main:    "load('a.star', 'x')\ndef main(i):\n  if i == None or not len(sorted(range(3))):\n    fail('no')\n  return attempt(files.read, 'a') or set([True, x])\n",
			modules: map[string]string{"a.star": "def x():\n  return attempt(files.read, str(None))\n"},
		},
		"no main":    {main: "x = 1\n", want: "does not define main"},
		"no input":   {main: "def main():\n  return 1\n", want: "one argument"},
		"two inputs": {main: "def main(a, b):\n  return 1\n", want: "one argument"},
		"names only": {main: "def main(**all):\n  return 1\n", want: "one argument"},
		"syntax":     {main: "def main(i):\n  return )\n", want: "unexpected ')'"},
		"undefined":  {main: "def main(i):\n  return nothing\n", want: "undefined: nothing"},
		"module":     {main: "load('a.star', 'x')\ndef main(i):\n  return x\n", want: `no module "a.star"`},
		"circle": {
			main: "load('a.star', 'x')\ndef main(i):\n  return x\n", want: `"a.star" loads itself`,
			modules: map[string]string{"a.star": "load('b.star', 'y')\nx = 1\n", "b.star": "load('a.star', 'x')\ny = 1\n"},
		},
		"long name": {main: "def main(i):\n  return " + long + "." + long + "()\n", want: "too long"},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := p.Check(t.Context(), Source{Main: c.main, Modules: c.modules})
			switch {
			case err != nil:
				t.Fatal(err)
			case c.want == "" && len(f.Problems) == 0:
			case c.want == "" || len(f.Problems) == 0 || !strings.Contains(f.Problems[0].Text, c.want):
				t.Errorf("%+v", f)
			}
		})
	}
}

const small = `{"openapi":"3.0.0","info":{"title":"Shop","version":"1"},"servers":[{"url":"https://api.example.com/v1"}],"paths":{"/items/{id}":{` +
	`"get":{"operationId":"getItem","parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]},` +
	`"delete":{"operationId":"deleteItem","parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]},` +
	`"trace":{}}}}`

func TestReadOpenAPI(t *testing.T) {
	p := newPool(t, 2)
	d, err := p.ReadOpenAPI(t.Context(), []byte(small))
	if err != nil {
		t.Fatal(err)
	}
	if d.Title != "Shop" || strings.Join(d.Servers, " ") != "https://api.example.com/v1" || len(d.Operations) != 2 || len(d.Skipped) != 1 {
		t.Fatalf("%+v", d)
	}
	get, del := d.Operations[0], d.Operations[1]
	if get.ID != "get_item" || get.Mutates || get.Destructive || string(get.Params) != `{"id":{"in":"path","name":"id"}}` {
		t.Errorf("%+v", get)
	}
	if del.ID != "delete_item" || !del.Mutates || !del.Destructive {
		t.Errorf("%+v", del)
	}
	if s := d.Skipped[0]; s.Method != "TRACE" || s.Path != "/items/{id}" || s.Reason == "" {
		t.Errorf("%+v", s)
	}
	_, err = p.ReadOpenAPI(t.Context(), []byte("hello"))
	if e, ok := errors.AsType[*DocumentError](err); !ok || e.Text == "" {
		t.Errorf("%#v", err)
	}
	if _, err = p.ReadOpenAPI(t.Context(), nil); err == nil {
		t.Error("nothing is a document")
	}
}
