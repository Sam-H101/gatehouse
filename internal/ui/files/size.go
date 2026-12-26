package files

import (
	"regexp"
	"strconv"
	"strings"
)

var units = []struct {
	name  string
	bytes int64
}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}}

// size writes bytes for people. It is short and not exact: "1.4 MiB".
func size(n int64) string {
	for _, u := range units {
		if n >= u.bytes {
			return strings.TrimSuffix(strconv.FormatFloat(float64(n)/float64(u.bytes), 'f', 1, 64), ".0") + " " + u.name
		}
	}
	return count(n, "byte", "bytes")
}

// exactSize is for a field: reading it again gives the same number.
func exactSize(n int64) string {
	for _, u := range units {
		if n >= u.bytes && n%u.bytes == 0 {
			return strconv.FormatInt(n/u.bytes, 10) + " " + u.name
		}
	}
	return strconv.FormatInt(n, 10) + " bytes"
}

// written is how people write a size. GB and GiB mean the same here, as in the programs that people know.
var written = regexp.MustCompile(`(?i)^([0-9]{1,19})(?:[.,]([0-9]{1,3}))? ?(bytes?|[KMGT]i?B?)$`)

// readSize reads what somebody has entered.
func readSize(field, s string) (int64, error) {
	wrong := fault(field, things[field]+" needs a number and a unit: 500 MiB or 2 GiB")
	m := written.FindStringSubmatch(strings.TrimSpace(strings.ReplaceAll(s, "\u202f", ""))) // the thin spaces of ui.Number
	if m == nil {
		return 0, wrong
	}
	unit := int64(1)
	for _, u := range units {
		if strings.EqualFold(m[3][:1], u.name[:1]) {
			unit = u.bytes
		}
	}
	whole, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || whole > (1<<62)/unit || unit == 1 && m[2] != "" {
		return 0, wrong
	}
	n := whole * unit
	if m[2] != "" {
		part, err := strconv.ParseFloat("0."+m[2], 64)
		if err != nil {
			return 0, wrong
		}
		n += int64(part * float64(unit))
	}
	if n > 1<<62 {
		return 0, wrong
	}
	return n, nil
}
