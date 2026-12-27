package audit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// copyEnds are the names of files that OpenCopy takes from a folder.
var copyEnds = []string{".jsonl", ".ndjson", ".json", ".log"}

// OpenCopy opens copies of the log for Verifier.Copy: files, and folders with files. In a folder it takes those that end in .jsonl, .ndjson, .json or .log,
// also with .gz, in the order of their names. An address of nothing that exists is an error, and so is a folder without such a file.
func OpenCopy(paths ...string) (io.ReadCloser, error) {
	c := &copies{}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			c.names = append(c.names, p)
			continue
		}
		entries, err := os.ReadDir(p) // sorted by name
		if err != nil {
			return nil, err
		}
		before := len(c.names)
		for _, e := range entries {
			name := strings.TrimSuffix(e.Name(), ".gz")
			if e.Type().IsRegular() && !strings.HasPrefix(name, ".") && slices.Contains(copyEnds, filepath.Ext(name)) {
				c.names = append(c.names, filepath.Join(p, e.Name()))
			}
		}
		if len(c.names) == before {
			return nil, fmt.Errorf("%s holds no file that ends in %s", p, strings.Join(copyEnds, ", "))
		}
	}
	if len(c.names) == 0 {
		return nil, errors.New("no copy was named")
	}
	return c, nil
}

// copies reads one file after the other, unpacks those that are packed, and ends each with a new line, so that a half line at the end of one does not
// spoil the first line of the next.
type copies struct {
	names []string
	file  *os.File
	in    io.Reader // nil: the next one has to be opened
}

func (c *copies) Read(p []byte) (int, error) {
	for {
		if c.in == nil {
			if len(c.names) == 0 {
				return 0, io.EOF
			}
			if err := c.next(); err != nil {
				return 0, err
			}
		}
		n, err := c.in.Read(p)
		if errors.Is(err, io.EOF) {
			err = c.Close()
		} else if err != nil {
			err = fmt.Errorf("%s: %w", c.file.Name(), err)
		}
		if n > 0 || err != nil {
			return n, err
		}
	}
}

func (c *copies) next() (err error) {
	if c.file, err = os.Open(c.names[0]); err != nil { //nolint:gosec // G304: the operator names the files
		return err
	}
	c.names = c.names[1:]
	b := bufio.NewReaderSize(c.file, 1<<16)
	c.in = b
	if magic, _ := b.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(b)
		if err != nil {
			return errors.Join(fmt.Errorf("%s: %w", c.file.Name(), err), c.Close())
		}
		c.in = z
	}
	c.in = io.MultiReader(c.in, strings.NewReader("\n"))
	return nil
}

// Close closes the file that is open.
func (c *copies) Close() error {
	c.in = nil
	if c.file == nil {
		return nil
	}
	f := c.file
	c.file = nil
	return f.Close()
}
