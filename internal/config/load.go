package config

import (
	"encoding"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

const envPrefix = "GATEHOUSE_"

// Load reads the file (path may be empty), applies GATEHOUSE_* variables and validates everything that the roles of this
// process need. It reports all mistakes at once.
func Load(path string, environ []string) (*Config, error) {
	c, err := read(path, environ)
	if err != nil {
		return nil, err
	}
	if err := c.validate(true, nil); err != nil {
		return nil, err
	}
	return c, nil
}

// LoadFor is for commands that do not play a role, such as a migration. It validates what is set, and of the settings that a
// role needs it demands only the named ones, for example "database.migrate_url".
func LoadFor(path string, environ []string, required ...string) (*Config, error) {
	c, err := read(path, environ)
	if err != nil {
		return nil, err
	}
	if err := c.validate(false, required); err != nil {
		return nil, err
	}
	return c, nil
}

// AdminListen reads http.admin_listen and nothing else. It is for the health check beside a running process, which may see only a part
// of what that process was started with. That one has accepted its configuration, so no other setting, and no secret that cannot be
// read from here, says anything about its health.
func AdminListen(path string, environ []string) (string, error) {
	address := Default().HTTP.AdminListen
	if path != "" {
		b, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the file
		if err != nil {
			return "", err
		}
		var file struct {
			HTTP struct {
				AdminListen *string `yaml:"admin_listen"`
			} `yaml:"http"`
		}
		if len(strings.TrimSpace(string(b))) > 0 {
			if err := yaml.Load(b, &file); err != nil {
				return "", fmt.Errorf("%s: %w", path, fileMistakes(err))
			}
		}
		if file.HTTP.AdminListen != nil {
			address = *file.HTTP.AdminListen
		}
	}
	for _, e := range environ {
		if v, ok := strings.CutPrefix(e, envPrefix+"HTTP_ADMIN_LISTEN="); ok {
			address = v
		}
	}
	if _, _, err := hostPort(address, true); err != nil {
		return "", fmt.Errorf("http.admin_listen %w", err)
	}
	return address, nil
}

func read(path string, environ []string) (*Config, error) {
	c := Default()
	if path != "" {
		b, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the file
		if err != nil {
			return nil, err
		}
		if len(strings.TrimSpace(string(b))) > 0 { // an empty file is a file without settings, not a mistake
			if err := yaml.Load(b, c, yaml.WithKnownFields()); err != nil {
				return nil, fmt.Errorf("%s: %w", path, fileMistakes(err))
			}
		}
	}
	env := map[string]string{}
	for _, e := range environ {
		if k, v, _ := strings.Cut(e, "="); strings.HasPrefix(k, envPrefix) {
			env[k] = v
		}
	}
	var errs []error
	walk(c, func(s setting) {
		text, ok := env[s.env()]
		if !ok || s.element {
			return
		}
		delete(env, s.env())
		if err := parse(s.value, text); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.env(), err))
		}
	})
	if len(env) > 0 {
		errs = append(errs, fmt.Errorf("unknown settings in the environment: %s", strings.Join(slices.Sorted(maps.Keys(env)), ", ")))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	c.complete()
	return c, nil
}

// complete fills in the defaults that depend on other settings.
func (c *Config) complete() {
	if slices.Equal(c.Roles, []string{"all"}) {
		c.Roles = []string{RoleGateway, RoleExecutor, RoleDatanode}
	}
	if c.Database.ListenURL.Reveal() == "" {
		c.Database.ListenURL = c.Database.URL
	}
	for i := range c.Auth.Issuers {
		is := &c.Auth.Issuers[i]
		fill(&is.Scopes, "openid", "profile", "email", "groups")
		fill(&is.Algorithms, defaultAlgorithms...)
		if is.GroupsClaim == "" {
			is.GroupsClaim = "groups"
		}
	}
	for i := range c.Auth.External {
		x := &c.Auth.External[i]
		fill(&x.Algorithms, defaultAlgorithms...)
		fill(&x.Types, "at+jwt")
		if x.Audience == "" {
			x.Audience = c.PublicURL + c.MCP.Path
		}
		if x.UserIssuer == "" {
			x.UserIssuer = x.Issuer
		}
	}
}

func fill(list *[]string, values ...string) {
	if len(*list) == 0 {
		*list = slices.Clone(values)
	}
}

// setting is one value of the configuration.
type setting struct {
	name    string // database.max_conns, or auth.issuers[0].client_id
	element bool   // it belongs to an element of a list
	field   reflect.StructField
	value   reflect.Value
}

func (s setting) env() string {
	return envPrefix + strings.ToUpper(strings.ReplaceAll(s.name, ".", "_"))
}

var (
	unmarshaler  = reflect.TypeFor[encoding.TextUnmarshaler]()
	secretType   = reflect.TypeFor[Secret]()
	durationType = reflect.TypeFor[time.Duration]()
)

// section reports whether a type is a group of settings and not a value.
func section(t reflect.Type) bool {
	return t.Kind() == reflect.Struct && !reflect.PointerTo(t).Implements(unmarshaler)
}

// walk calls f for every setting, in the order of the structs. A list of structs comes first as a whole and then with the
// settings of its elements.
func walk(c *Config, f func(setting)) { walkStruct(reflect.ValueOf(c).Elem(), "", false, f) }

func walkStruct(v reflect.Value, prefix string, element bool, f func(setting)) {
	for i := range v.NumField() {
		sf, fv := v.Type().Field(i), v.Field(i)
		name := prefix + sf.Tag.Get("yaml")
		if section(sf.Type) {
			walkStruct(fv, name+".", element, f)
			continue
		}
		f(setting{name, element, sf, fv})
		if sf.Type.Kind() == reflect.Slice && section(sf.Type.Elem()) {
			for j := range fv.Len() {
				walkStruct(fv.Index(j), fmt.Sprintf("%s[%d].", name, j), true, f)
			}
		}
	}
}

// parse sets a value from the text of an environment variable. Lists are separated by commas, maps are name=value,name=value.
func parse(v reflect.Value, text string) error {
	if u, ok := v.Addr().Interface().(encoding.TextUnmarshaler); ok {
		return u.UnmarshalText([]byte(text))
	}
	if v.Type() == durationType {
		d, err := time.ParseDuration(text)
		v.SetInt(int64(d))
		return err
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(text)
		return nil
	case reflect.Bool:
		b, err := strconv.ParseBool(text)
		v.SetBool(b)
		return err
	case reflect.Int, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(text, 10, v.Type().Bits())
		v.SetInt(n)
		return err
	case reflect.Uint64:
		n, err := strconv.ParseUint(text, 10, 64)
		v.SetUint(n)
		return err
	case reflect.Float64:
		n, err := strconv.ParseFloat(text, 64)
		v.SetFloat(n)
		return err
	case reflect.Slice:
		if section(v.Type().Elem()) {
			return errors.New("this list can only be set in the file")
		}
		v.SetZero()
		for part := range parts(text) {
			e := reflect.New(v.Type().Elem()).Elem()
			if err := parse(e, part); err != nil {
				return err
			}
			v.Set(reflect.Append(v, e))
		}
		return nil
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		for part := range parts(text) {
			name, value, ok := strings.Cut(part, "=")
			key := reflect.ValueOf(strings.TrimSpace(name))
			if !ok || v.MapIndex(key).IsValid() {
				return errors.New("want name=value,name=value with every name once")
			}
			v.SetMapIndex(key, reflect.ValueOf(strings.TrimSpace(value)))
		}
		return nil
	}
	return errors.New("this setting cannot be set from the environment")
}

func parts(text string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		if strings.TrimSpace(text) == "" {
			return
		}
		for p := range strings.SplitSeq(text, ",") {
			if !yield(strings.TrimSpace(p)) {
				return
			}
		}
	}
}

// Setting is one setting as an administrator may see it.
type Setting struct {
	Name    string `json:"name"`    // database.max_conns
	Value   string `json:"value"`   // "[secret]" for a secret that is set, empty for whatever is not set
	Changed bool   `json:"changed"` // it differs from the default
	Planned bool   `json:"planned"` // this version does nothing with it
}

// Settings lists the whole configuration for display. Secrets are hidden, and it is all text, so it can go on a page.
func (c *Config) Settings() []Setting {
	defaults := map[string]string{}
	walk(Default(), func(s setting) { defaults[s.name] = display(s.value) })
	var out []Setting
	walk(c, func(s setting) {
		if s.value.Kind() == reflect.Slice && section(s.value.Type().Elem()) {
			return // its elements follow
		}
		v := display(s.value)
		out = append(out, Setting{Name: s.name, Value: v, Changed: v != defaults[s.name], Planned: planned(s.field)})
	})
	return out
}

func planned(f reflect.StructField) bool { return f.Tag.Get("planned") != "" }

// WithoutEffect names the settings that somebody has changed and that this version does nothing with.
func (c *Config) WithoutEffect() []string {
	var out []string
	for _, s := range c.Settings() {
		if s.Planned && s.Changed {
			out = append(out, s.Name)
		}
	}
	return out
}

func display(v reflect.Value) string {
	switch {
	case v.Type() == secretType:
		if v.Interface().(Secret).Reveal() == "" {
			return ""
		}
		return hidden
	case v.Type() == durationType:
		return duration(time.Duration(v.Int()))
	case v.Kind() == reflect.Slice:
		var l []string
		for i := range v.Len() {
			l = append(l, display(v.Index(i)))
		}
		return strings.Join(l, ", ")
	case v.Kind() == reflect.Map:
		var l []string
		for _, k := range v.MapKeys() {
			l = append(l, k.String()+"="+display(v.MapIndex(k)))
		}
		slices.Sort(l)
		return strings.Join(l, ", ")
	}
	return userInfo.ReplaceAllString(fmt.Sprint(v.Interface()), "://"+hidden+"@")
}

// userInfo is a user name and password in an address. A setting that is an address and no Secret can have them, such as audit.stream.
var userInfo = regexp.MustCompile(`://[^/?#\s,]*@`)

// duration writes 5m and not 5m0s.
func duration(d time.Duration) string {
	s := d.String()
	for _, zero := range []string{"m0s", "h0m"} {
		if strings.HasSuffix(s, zero) {
			s = s[:len(s)-2]
		}
	}
	return s
}
