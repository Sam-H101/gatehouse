package audit

import (
	"context"
	"time"

	"example.com/gatehouse/internal/audit/db"
)

// wholeBack is how many events of a chain Whole looks at. At a thousand events a second in one chain, which is far above the target, that is most
// of a minute, and whoever asks does so every few seconds.
const wholeBack = 50_000

// Whole reports whether the database still has the newest events that this process has stored in it. After a standby took over that had not received
// everything, some are missing, and the chain goes on behind a gap. The database cannot show that by itself, because what went on with the same
// numbers looks right.
func (w *Writer) Whole(ctx context.Context) (bool, error) {
	for _, l := range w.all {
		c := l.known.Load()
		// Retention can have dropped the day of a chain that has been silent for longer.
		if c == nil || c.seq == 0 || time.UnixMicro(c.last).Before(w.o.Now().Add(-12*time.Hour)) {
			continue
		}
		after := max(0, c.seq-wholeBack)
		r, err := w.q.ChainEnd(ctx, db.ChainEndParams{WriterID: c.id, After: after, Since: c.day.Add(-24 * time.Hour)})
		if err != nil {
			return false, err
		}
		if r.Newest < c.seq || r.Events != r.Newest-after {
			return false, nil
		}
	}
	return true, nil
}
