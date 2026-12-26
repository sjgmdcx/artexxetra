package weblog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const (
	pollEvery = time.Second
	batchSize = 5000
	maxLine   = 64 << 10
	headSize  = 1024
)

// Follower reads one access log and keeps up with it as the server writes to it.
type Follower struct {
	// Parse reads one line. It is the combined access log format unless changed
	// before Run, which lets other line-based logs be followed the same way.
	Parse func(string) (event.Event, error)

	store *store.Store
	log   store.Log
	file  *os.File
}

// NewFollower continues where the last run stopped reading file. The combined
// format does not name the site, so host names it.
func NewFollower(ctx context.Context, s *store.Store, file, host string) (*Follower, error) {
	l, err := s.Log(ctx, file)
	if err != nil {
		return nil, err
	}
	l.Host = host
	return &Follower{Parse: Parse, store: s, log: l}, nil
}

// Run follows the log until ctx ends. Problems with the file are reported and
// tried again, because servers replace their logs while they run.
func (f *Follower) Run(ctx context.Context) {
	defer func() { f.file.Close() }()
	var last string
	for {
		problem := ""
		if err := f.Poll(ctx); err != nil && ctx.Err() == nil {
			problem = err.Error()
		}
		if problem != last && problem != "" {
			slog.Warn("could not read the web log, trying again", "file", f.log.File, "error", problem)
		}
		last = problem
		select {
		case <-ctx.Done():
			return
		case <-time.After(pollEvery):
		}
	}
}

// Poll stores every complete line written since the last call.
func (f *Follower) Poll(ctx context.Context) error {
	if f.file == nil {
		file, err := os.Open(f.log.File)
		if err != nil {
			return err
		}
		f.file = file
	}
	if err := f.read(ctx); err != nil {
		return err
	}
	// Log rotation renames the file and starts a new one. Finish the old one first.
	current, err := os.Stat(f.log.File)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	opened, err := f.file.Stat()
	if err != nil {
		return err
	}
	if os.SameFile(current, opened) {
		return nil
	}
	if err := f.read(ctx); err != nil {
		return err
	}
	f.file.Close()
	f.file = nil
	f.log.Offset, f.log.Head = 0, nil
	return f.Poll(ctx)
}

func (f *Follower) read(ctx context.Context) error {
	if replaced, err := f.replaced(); err != nil {
		return err
	} else if replaced {
		slog.Warn("the web log was replaced, reading it from the start. Lines written just before that may be missing", "file", f.log.File)
		f.log.Offset, f.log.Head = 0, nil
	}
	if _, err := f.file.Seek(f.log.Offset, io.SeekStart); err != nil {
		return err
	}
	lines := bufio.NewReaderSize(f.file, maxLine)
	for {
		next := f.log
		var events []event.Event
		var newest time.Time
		unreadable := 0
		done := false
		for !done && len(events) < batchSize {
			line, size, err := readLine(lines)
			if errors.Is(err, io.EOF) {
				done = true // an unfinished line is read again once it is complete
				break
			}
			if err != nil {
				return err
			}
			next.Offset += size
			e, err := f.Parse(line)
			if err != nil {
				next.Skipped++
				if !errors.Is(err, event.ErrLeftOut) {
					unreadable++
				}
				continue
			}
			e.Host = next.Host
			next.Stored++
			if e.Time.After(newest) {
				newest = e.Time
			}
			events = append(events, e)
		}
		if next.Offset == f.log.Offset {
			return nil
		}
		if len(next.Head) < headSize {
			next.Head = make([]byte, min(next.Offset, headSize))
			if _, err := f.file.ReadAt(next.Head, 0); err != nil {
				return err
			}
		}
		if err := f.store.Add(ctx, events, next); err != nil {
			return err
		}
		lines := int(next.Stored + next.Skipped - f.log.Stored - f.log.Skipped)
		if err := f.store.Arrived(ctx, next.File, lines, unreadable, newest); err != nil {
			slog.Warn("could not record when a log arrived", "file", next.File, "error", err)
		}
		f.log = next
		if done {
			return nil
		}
	}
}

// replaced reports whether the file no longer starts with what was already read.
func (f *Follower) replaced() (bool, error) {
	head := make([]byte, len(f.log.Head))
	if _, err := f.file.ReadAt(head, 0); err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	info, err := f.file.Stat()
	if err != nil {
		return false, err
	}
	return info.Size() < f.log.Offset || !bytes.Equal(head, f.log.Head), nil
}

// readLine returns one line without its ending, and its size in the file. A line
// longer than maxLine comes back empty, so that it is skipped and counted.
func readLine(r *bufio.Reader) (line string, size int64, err error) {
	for {
		part, err := r.ReadSlice('\n')
		size += int64(len(part))
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return "", 0, err
		}
		if size == int64(len(part)) {
			line = string(bytes.TrimRight(part, "\r\n"))
		}
		return line, size, nil
	}
}
