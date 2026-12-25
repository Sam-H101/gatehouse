package ui

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Chart is a row of columns over time, each of them a stack of a few parts.
//
//	ui.Chart{
//		Title: "Calls in the last 24 hours", Series: []ui.Series{{"done", ui.Plain}, {"denied", ui.Warn}, {"failed", ui.Bad}},
//		Bars: []ui.Bar{{At: h.Start, Values: []int64{h.Calls - h.Denied - h.Failed, h.Denied, h.Failed}}},
//	}
type Chart struct {
	Title  string
	Series []Series // the first one is at the bottom
	Bars   []Bar    // the oldest first
}

// Series is one part of every column. It is Plain, Good, Warn or Bad: a chart here shows states and no other categories.
type Series struct {
	Name string // stands behind a number: "denied"
	Tone Tone
}

// Bar is one column.
type Bar struct {
	At     time.Time
	Values []int64 // one for each Series
}

const (
	slot        = 24 // width of a column with the space around it; the browser stretches it
	barWidth    = 16
	chartHeight = 160 // is not stretched, so gaps stay as they are
	barGap      = 2
)

type rect struct {
	Tone       Tone
	X, Y, W, H string
}

func (c Chart) max() int64 {
	var most int64 = 1
	for _, b := range c.Bars {
		most = max(most, b.total())
	}
	return roundUp(most)
}

func (b Bar) total() (n int64) {
	for _, v := range b.Values {
		n += max(v, 0)
	}
	return n
}

// roundUp finds the end of an axis whose half is a whole number, too: 2, 4, 10, 20, 40, 100 and so on.
func roundUp(n int64) int64 {
	for step := int64(1); step < 1<<58; step *= 10 {
		for _, m := range []int64{2, 4, 10} {
			if n <= m*step {
				return m * step
			}
		}
	}
	return n
}

// rects are the parts of column i. Whatever is not zero can be seen: one failed call among thousands is what people look for.
func (c Chart) rects(i int) []rect {
	most := float64(c.max())
	y := float64(chartHeight)
	var out []rect
	for s, v := range c.Bars[i].Values {
		if v <= 0 || s >= len(c.Series) {
			continue
		}
		h := max(float64(v)/most*(chartHeight-2*barGap), 3)
		y = max(y-h, 0)
		out = append(out, rect{c.Series[s].Tone, strconv.Itoa(i*slot + (slot-barWidth)/2), number(y), strconv.Itoa(barWidth), number(h)})
		y -= barGap
	}
	return out
}

func number(f float64) string { return strconv.FormatFloat(f, 'f', 1, 64) }

func (c Chart) box() string { return fmt.Sprintf("0 0 %d %d", len(c.Bars)*slot, chartHeight) }

// words says what a column shows: "120 done, 3 denied".
func (c Chart) words(values []int64) string {
	var parts []string
	for i, s := range c.Series {
		if i < len(values) && (values[i] != 0 || i == 0) {
			parts = append(parts, Number(values[i])+" "+s.Name)
		}
	}
	return strings.Join(parts, ", ")
}

func (c Chart) sums() []int64 {
	out := make([]int64, len(c.Series))
	for _, b := range c.Bars {
		for i, v := range b.Values {
			if i < len(out) {
				out[i] += v
			}
		}
	}
	return out
}

// labelled says which columns have their time below them: about six.
func (c Chart) labelled(i int) bool { return i%max(1, (len(c.Bars)+5)/6) == 0 }

func share(value, most int64) string {
	if value <= 0 || most <= 0 {
		return "0"
	}
	return number(max(min(float64(value)/float64(most), 1)*100, 1))
}
