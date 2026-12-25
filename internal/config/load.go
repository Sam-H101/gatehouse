package config

import (
	"encoding"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

// Secret never prints itself. In the file it is either the value or "file:/run/secrets/name". The value sits behind a
// pointer, because fmt ignores String and GoString for verbs that do not fit (%d, %t, %p) and prints the fields.
type Secret struct{ v *string }

func (Secret) String() string               { return "[secret]" }
func (Secret) GoString() string             { return "[secret]" }
func (Secret) MarshalText() ([]byte, error) { return []byte("[secret]"), nil }
func (s Secret) Reveal() string {
	if s.v == nil {
		return ""
	}
	return *s.v
}
func (s *Secret) UnmarshalText(b []byte) error {
	if p, ok := strings.CutPrefix(string(b), "file:"); ok {
		c, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		b = c
	}
	v := strings.TrimSpace(string(b))
	s.v = &v
	return nil
}

// Load reads the file (path may be empty), applies GATEHOUSE_* variables and validates.
func Load(path string, environ []string) (*Config, error) {
	c := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := yaml.Load(b, c, yaml.WithKnownFields()); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	env := map[string]string{}
	for _, e := range environ {
		if k, v, _ := strings.Cut(e, "="); strings.HasPrefix(k, "GATEHOUSE_") {
			env[k] = v
		}
	}
	if err := override(reflect.ValueOf(c).Elem(), "GATEHOUSE", env); err != nil {
		return nil, err
	}
	if len(env) > 0 { // override removed the ones it knows
		return nil, fmt.Errorf("unknown settings in the environment: %s", strings.Join(slices.Sorted(maps.Keys(env)), ", "))
	}
	if c.PublicURL == "" {
		return nil, errors.New("public_url (GATEHOUSE_PUBLIC_URL) is required")
	}
	return c, nil
}

// override sets each scalar or list-of-text field from PREFIX_YAML_NAME. Lists of structs stay in the file.
func override(v reflect.Value, prefix string, env map[string]string) error {
	for i := range v.NumField() {
		f, sf := v.Field(i), v.Type().Field(i)
		name := prefix + "_" + strings.ToUpper(sf.Tag.Get("yaml"))
		if f.Kind() == reflect.Struct && !reflect.PointerTo(f.Type()).Implements(reflect.TypeFor[encoding.TextUnmarshaler]()) {
			if err := override(f, name, env); err != nil {
				return err
			}
			continue
		}
		s, ok := env[name]
		if !ok {
			continue
		}
		delete(env, name)
		var err error
		switch p := f.Addr().Interface().(type) {
		case encoding.TextUnmarshaler:
			err = p.UnmarshalText([]byte(s))
		case *string:
			*p = s
		case *[]string:
			*p = strings.Split(s, ",")
		case *time.Duration:
			*p, err = time.ParseDuration(s)
		case *int32:
			var n int64
			n, err = strconv.ParseInt(s, 10, 32)
			*p = int32(n)
		case *bool:
			*p, err = strconv.ParseBool(s)
		default:
			err = errors.New("cannot be set from the environment")
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}
