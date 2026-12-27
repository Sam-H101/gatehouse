package bridge

import (
	"bufio"
	"errors"
	"io"
	"log/slog"

	"golang.org/x/time/rate"
)

const (
	longestLine    = 4 << 10 // bytes of one line of the program that are kept
	linesPerSecond = 50
	linesAtOnce    = 500 // a stack trace arrives in one piece
)

// logLines writes what the program says on its error output to the log, one record per line. Neither a long line nor many of them can fill it:
// the rest of a long line is cut off, and of too many lines only the number is told.
func logLines(from io.Reader, log *slog.Logger) {
	r := bufio.NewReaderSize(from, longestLine)
	limit, dropped := rate.NewLimiter(linesPerSecond, linesAtOnce), 0
	tell := func() {
		if dropped > 0 {
			log.Warn("the program wrote more than the log takes", "lines_left_out", dropped)
			dropped = 0
		}
	}
	defer tell()
	for {
		b, err := r.ReadSlice('\n')
		text, cut := withoutBreak(string(b)), errors.Is(err, bufio.ErrBufferFull)
		for errors.Is(err, bufio.ErrBufferFull) { // the rest of the line
			_, err = r.ReadSlice('\n')
		}
		switch {
		case text == "":
		case !limit.Allow():
			dropped++
		case cut:
			tell()
			log.Info("program", "line", text, "cut", true)
		default:
			tell()
			log.Info("program", "line", text)
		}
		if err != nil {
			return
		}
	}
}
