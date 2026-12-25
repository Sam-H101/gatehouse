package access_test

import (
	stdhtml "html"
	"net/url"
	"regexp"
	"strings"
)

var (
	inline = regexp.MustCompile(`</?(?:a|b|bdi|code|strong)(?:\s[^>]*)?>`)
	tags   = regexp.MustCompile(`<[^>]*>`)
	spaces = regexp.MustCompile(`\s+`)
)

// plain is the text of a piece of HTML, with one space for each gap.
func plain(html string) string {
	return strings.TrimSpace(spaces.ReplaceAllString(stdhtml.UnescapeString(tags.ReplaceAllString(inline.ReplaceAllString(html, ""), " ")), " "))
}

var (
	mainForm = regexp.MustCompile(`(?s)<main.*?<form method="post"[^>]*>(.*?)</form>`)
	controls = regexp.MustCompile(`(?s)<input([^>]*)>|<textarea([^>]*)>\n?(.*?)</textarea>|<select([^>]*)>(.*?)</select>`)
	choices  = regexp.MustCompile(`<option([^>]*)>`)
	attrs    = regexp.MustCompile(`([\w-]+)(?:="([^"]*)")?`)
)

func attributes(tag string) map[string]string {
	out := map[string]string{}
	for _, m := range attrs.FindAllStringSubmatch(tag, -1) {
		out[m[1]] = stdhtml.UnescapeString(m[2])
	}
	return out
}

// filled is what a browser would send for the first form of the page, without a button.
func filled(html string) url.Values {
	out := url.Values{}
	m := mainForm.FindStringSubmatch(html)
	if m == nil {
		return out
	}
	for _, c := range controls.FindAllStringSubmatch(m[1], -1) {
		switch {
		case c[2] != "":
			out.Add(attributes(c[2])["name"], stdhtml.UnescapeString(c[3]))
		case c[4] != "":
			value, first := "", true
			for _, o := range choices.FindAllStringSubmatch(c[5], -1) {
				a := attributes(o[1])
				if _, chosen := a["selected"]; chosen || first {
					value, first = a["value"], false
				}
			}
			out.Add(attributes(c[4])["name"], value)
		default:
			a := attributes(c[1])
			_, checked := a["checked"]
			if (a["type"] == "radio" || a["type"] == "checkbox") && !checked || a["name"] == "" {
				continue
			}
			out.Add(a["name"], a["value"])
		}
	}
	return out
}
