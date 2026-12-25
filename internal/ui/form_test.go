package ui

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

type common struct {
	Name string `form:"name,required"`
}

type everything struct {
	common
	Text     string         `form:"text"`
	Raw      string         `form:"raw,raw"`
	Yes      bool           `form:"yes"`
	Count    int            `form:"count"`
	Large    int64          `form:"large"`
	Life     time.Duration  `form:"life"`
	Expires  time.Time      `form:"expires"`
	ID       uuid.UUID      `form:"id"`
	Kind     core.Kind      `form:"kind"`
	Many     []string       `form:"many"`
	Networks []netip.Prefix `form:"networks"`
	Person   Picked         `form:"person"`
	Inner    int            `form:"-"`
}

func post(t *testing.T, body string, into any) error {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/x?text=from+a+link&evil=1", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	return Decode(r, into)
}

func TestDecode(t *testing.T) {
	var got everything
	err := post(t, "_token=x&name=+Ann+&raw=+a%0D%0Ab+&yes=on&count=-3&large=9000000000&life=36h&expires=2026-05-04T12%3A30%3A00.000Z&id=01890000-0000-7000-8000-000000000001"+
		"&kind=invalid&many=a&many=&many=+b+&networks=192.0.2.0%2F24&networks=&networks=2001%3Adb8%3A%3A%2F32&person=id-1&person_text=Bob&person_for=Bob", &got)
	want := everything{
		common: common{"Ann"}, Raw: " a\nb ", Yes: true, Count: -3, Large: 9000000000, Life: 36 * time.Hour, Expires: now, ID: uuid.MustParse("01890000-0000-7000-8000-000000000001"),
		Kind: core.Invalid, Many: []string{"a", "b"}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}, Person: Picked{ID: "id-1", Text: "Bob"},
	}
	if err != nil || !reflect.DeepEqual(got, want) { // Text is empty: what stands in the address does not count
		t.Errorf("%v\n%+v\n%+v", err, got, want)
	}
}

func TestDecodeRefusals(t *testing.T) {
	for body, want := range map[string]Faults{
		"":                                 {{"name", "Name: this is needed."}},
		"name=+":                           {{"name", "Name: this is needed."}},
		"name=a&name=b":                    {{"name", "Name: only one value is possible."}},
		"name=a&admin=true":                {{"", "The form has a field that is not known here. Reload the page and try again."}},
		"name=a%00b":                       {{"name", "Name: this has characters that are not possible here."}},
		"name=a%1b":                        {{"name", "Name: this has characters that are not possible here."}},
		"name=%ff":                         {{"name", "Name: this has characters that are not possible here."}},
		"name=a&count=1.5":                 {{"count", "Count: “1.5” is not a whole number."}},
		"name=a&count=9999999999999999999": {{"count", "Count: “9999999999999999999” is not a whole number."}},
		"name=a&yes=maybe":                 {{"yes", "Yes: “maybe” is neither yes nor no."}},
		"name=a&life=-1h":                  {{"life", "Life: “-1h” is not a length of time."}},
		"name=a&expires=tomorrow":          {{"expires", "Expires: “tomorrow” is not a date and time."}},
		"name=a&expires=0001-01-01":        {{"expires", "Expires: “0001-01-01” is not a date and time."}},
		"name=a&id=7":                      {{"id", "Id: “7” is not possible here."}},
		"name=a&networks=192.0.2.0/24&networks=x": {{"networks", "Networks: “x” is not a network such as 192.0.2.0/24."}},
		"name=a&many=ok&many=%fe":                 {{"many", "Many: this has characters that are not possible here."}},
		"count=x&name=":                           {{"name", "Name: this is needed."}, {"count", "Count: “x” is not a whole number."}},
	} {
		var into everything
		err := post(t, body, &into)
		got, ok := errors.AsType[Faults](err)
		if !ok || !reflect.DeepEqual(got, want) || !core.Is(err, core.Invalid) || core.Public(err).Field != want[0].Field {
			t.Errorf("%s: %#v", body, err)
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/", strings.NewReader("name=a"))
	r.Header.Set("Content-Type", "text/plain") // another site can send this without asking the browser
	if err := Decode(r, &everything{}); !core.Is(err, core.Invalid) || core.Public(err).Message != "the form could not be read" {
		t.Errorf("text/plain: %v", err)
	}
	if err := post(t, "name=%zz", &everything{}); !core.Is(err, core.Invalid) {
		t.Errorf("a broken body: %v", err)
	}
	// Mistakes of a screen are no fault of the person.
	for name, into := range map[string]any{
		"no pointer": everything{}, "no struct": new(string), "no tag": &struct{ Name string }{}, "a type that no form can fill": &struct {
			X map[string]string `form:"name"`
		}{},
	} {
		if err := post(t, "name=a", into); err == nil || core.Is(err, core.Invalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDecodeQuery(t *testing.T) {
	var f struct {
		State  string `form:"state"`
		Person Picked `form:"person"`
	}
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/agents?state=active&person=id-1&q=x&after=y&utm=z", nil)
	if err := DecodeQuery(r, &f); err != nil || f.State != "active" || f.Person.ID != "id-1" {
		t.Errorf("%v %+v", err, f)
	}
}

func TestListing(t *testing.T) {
	for query, want := range map[string]admin.Listing{
		"":                              {},
		"q=+a+b+&after=k&limit=50":      {Search: "a b", After: "k", Limit: 50},
		"limit=0":                       {},
		"limit=100000":                  {},
		"limit=-1":                      {},
		"limit=x":                       {},
		"q=a%ffb":                       {Search: "ab"},
		"q=" + strings.Repeat("ä", 300): {Search: strings.Repeat("ä", 200)},
	} {
		if got := Listing(httptest.NewRequestWithContext(t.Context(), "GET", "/?"+query, nil)); got != want {
			t.Errorf("%.40s: %+v", query, got)
		}
	}
}

// The text and the id of a PickField travel apart. What the person reads decides.
func TestPicked(t *testing.T) {
	people := []Choice{{"1", "Dan Sample", "dan@example.com"}, {"2", "Erin Sample", "erin@example.com"}, {"3", "Sample", ""}, {"4", "Bob", "bob@example.com"}}
	search := func(_ context.Context, _ *core.Principal, text string) ([]Choice, error) {
		var out []Choice
		for _, c := range people {
			if strings.Contains(strings.ToLower(c.Text+c.Note), strings.ToLower(text)) {
				out = append(out, c)
			}
		}
		return out, nil
	}
	for _, c := range []struct {
		name, form, id string
		matches        int
		fault          string
	}{
		{name: "chosen", form: "person=4&person_text=Bob&person_for=Bob", id: "4"},
		{name: "chosen, then changed by hand", form: "person=4&person_text=dan&person_for=Bob", id: "1"},
		{name: "chosen, then deleted", form: "person=4&person_text=&person_for=Bob"},
		{name: "typed exactly, although others fit", form: "person_text=sample", id: "3"},
		{name: "typed as the address", form: "person_text=ERIN@example.com", id: "2"},
		{name: "several fit", form: "person_text=sampl", matches: 3, fault: "More than one fits. Choose one of them."},
		{name: "one of several chosen", form: "person_text=sampl&person_match=2", id: "2"},
		{name: "nobody fits", form: "person_text=zoe", fault: "Nothing fits “zoe”."},
		{name: "nothing", form: ""},
	} {
		var in struct {
			Person Picked `form:"person"`
		}
		if err := post(t, c.form, &in); err != nil {
			t.Fatal(err)
		}
		err := in.Person.Resolve(t.Context(), nil, "person", search)
		f, _ := errors.AsType[Faults](err)
		if in.Person.ID != c.id || len(in.Person.Matches) != c.matches || f.For("person") != c.fault {
			t.Errorf("%s: %+v %v", c.name, in.Person, err)
		}
	}
	broken := errors.New("no database")
	p := Picked{Text: "x"}
	if err := p.Resolve(t.Context(), nil, "person", func(context.Context, *core.Principal, string) ([]Choice, error) { return nil, broken }); !errors.Is(err, broken) {
		t.Errorf("%v", err)
	}
}

func FuzzDecode(f *testing.F) {
	for _, s := range []string{"name=a&count=1", "name=%00", "name=a&networks=::/0&expires=2026-05-04", "person_text=%ff", "a;b", "=", "%"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		var in everything
		if err := post(t, body, &in); err != nil {
			if !core.Is(err, core.Invalid) {
				t.Fatalf("%q: %v", body, err)
			}
			return
		}
		form, _ := url.ParseQuery(body)
		for k := range form {
			if k == "admin" || k == "Name" {
				t.Fatalf("%q was accepted", body)
			}
		}
		for _, s := range append(in.Many, in.Name, in.Text, in.Raw, in.Person.Text, in.Person.ID) {
			if !utf8.ValidString(s) || strings.ContainsAny(s, "\x00\r\x1b") && !strings.Contains(s, "\r") {
				t.Fatalf("%q gives %q", body, s)
			}
		}
		if in.Name == "" {
			t.Fatalf("%q has no name", body)
		}
	})
}

func FuzzReadTime(f *testing.F) {
	for _, s := range []string{"2026-05-04T12:30", "2026-05-04T12:30:00+02:00", "2026-05-04", "9999-12-31T23:59:59-23:59", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if at, ok := readTime(s); ok {
			if _, err := at.MarshalJSON(); err != nil || at.Location() != time.UTC {
				t.Fatalf("%q gives %v, which nothing can store: %v", s, at, err)
			}
		}
	})
}

func TestFormTokenNameIsKnown(t *testing.T) {
	if err := post(t, httpx.FormTokenField+"=x&name=a", &common{}); err != nil {
		t.Error(err)
	}
}
