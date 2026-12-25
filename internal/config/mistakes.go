package config

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

// fileMistakes says what is wrong with the file without quoting it. The library's messages quote the value or the first characters of it,
// and near a mistake that can be a secret: a password that begins with *, ! or &, or one that stands a line too high.
func fileMistakes(err error) error {
	if all, ok := errors.AsType[*yaml.LoadErrors](err); ok {
		var out []error
		for _, e := range all.Errors {
			out = append(out, fileMistake(e))
		}
		return errors.Join(out...)
	}
	if one, ok := errors.AsType[*yaml.LoadError](err); ok {
		return fileMistake(one)
	}
	return errors.New("is not valid YAML")
}

var (
	aboutSetting = regexp.MustCompile(`^(?:field ([a-z][a-z0-9_]{0,40}) (not found|already set) in type config\.\w+|mapping key "([a-z][a-z0-9_]{0,40})" (already defined) at line \d+)$`)

	// What a setting wants, by the Go type at the end of a message.
	wanted = []struct{ goType, text string }{
		{"config.Secret (TextUnmarshaler)", "a text"},
		{"string", "a text"},
		{"bool", "true or false"},
		{"time.Duration", "a duration such as 30s"},
		{"int", "a whole number"},
		{"int32", "a whole number"},
		{"int64", "a whole number"},
		{"uint64", "a whole number"},
		{"float64", "a number"},
	}
	parsed = []struct{ start, text string }{
		{"netip.ParsePrefix(", "a network such as 192.0.2.0/24"},
		{"netip.ParseAddr(", "an IP address"},
	}
)

func fileMistake(e *yaml.LoadError) error {
	where := ""
	if e.Mark.Line > 0 {
		where = fmt.Sprintf("line %d: ", e.Mark.Line)
	}
	return errors.New(where + mistakeText(e))
}

func mistakeText(e *yaml.LoadError) string {
	if file, ok := errors.AsType[*fs.PathError](e.Unwrap()); ok {
		return file.Error() // of a secret that is in a file of its own
	}
	switch e.Stage {
	case yaml.ReaderStage, yaml.ScannerStage, yaml.ParserStage:
		// These are fixed texts, with one exception.
		if strings.Contains(e.Message, "allowed in a YAML tag") {
			return "a value that begins with ! must be in quotes"
		}
		return e.Message
	case yaml.ComposerStage:
		return "a value that begins with * must be in quotes"
	case yaml.ResolverStage:
		return "a value does not fit its tag: one that begins with ! must be in quotes"
	}
	if m := aboutSetting.FindStringSubmatch(e.Message); m != nil {
		if m[2] == "not found" {
			return fmt.Sprintf("there is no setting %q here", m[1])
		}
		return fmt.Sprintf("the setting %q is there twice", m[1]+m[3])
	}
	switch {
	case strings.HasPrefix(e.Message, "field "):
		return "there is something that is not the name of a setting"
	case strings.HasPrefix(e.Message, "mapping key "):
		return "a name is there twice"
	case strings.Contains(e.Message, "single document"):
		return "there is more than one document in the file"
	case strings.HasPrefix(e.Message, "cannot construct "):
		_, goType, _ := cutLast(e.Message, " into ")
		for _, w := range wanted {
			if goType == w.goType {
				return "the value must be " + w.text
			}
		}
		switch {
		case strings.HasPrefix(goType, "[]"):
			return "the value must be a list"
		case strings.HasPrefix(goType, "map[") || strings.HasPrefix(goType, "config."):
			return "there must be names with values here"
		}
	}
	for _, p := range parsed {
		if strings.HasPrefix(e.Message, p.start) {
			return "the value must be " + p.text
		}
	}
	return "the value does not fit here"
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}
