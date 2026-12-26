package code_test

import (
	"encoding/xml"
	"slices"
	"strings"
)

// inputs is what a browser would send of the form of a draft, without a button: names and values, in their order.
func inputs(body string) (out []string) {
	_, body, _ = strings.Cut(body, "<body")
	d := xml.NewDecoder(strings.NewReader("<body" + body))
	d.Strict, d.AutoClose, d.Entity = false, xml.HTMLAutoClose, xml.HTMLEntity
	inside, field, value := false, "", ""
	any := false
	for {
		token, err := d.Token()
		if err != nil {
			return out
		}
		switch x := token.(type) {
		case xml.StartElement:
			get := func(name string) (string, bool) {
				i := slices.IndexFunc(x.Attr, func(a xml.Attr) bool { return a.Name.Local == name })
				if i < 0 {
					return "", false
				}
				return x.Attr[i].Value, true
			}
			name, _ := get("name")
			switch x.Name.Local {
			case "form":
				class, _ := get("class")
				inside = strings.Contains(class, "draft")
			case "input":
				kind, _ := get("type")
				now, has := get("value")
				if _, on := get("checked"); !inside || name == "" || name == "_token" || (kind == "checkbox" || kind == "radio") && !on {
					continue
				}
				if !has {
					now = "on"
				}
				out = append(out, name, now)
			case "textarea", "select":
				field, value, any = name, "", false
			case "option":
				now, _ := get("value")
				if _, on := get("selected"); on || !any {
					value = now
				}
				any = true
			}
		case xml.CharData:
			if field != "" && !any {
				value += string(x)
			}
		case xml.EndElement:
			switch {
			case x.Name.Local == "form":
				inside = false
			case inside && field != "" && (x.Name.Local == "textarea" || x.Name.Local == "select"):
				if x.Name.Local == "textarea" {
					value = strings.TrimPrefix(value, "\n")
				}
				out, field = append(out, field, value), ""
			}
		}
	}
}
