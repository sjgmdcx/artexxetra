package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"syscall"

	"github.com/sjgmdcx/artexxetra/defensive/internal/audit"
)

const (
	maxLine  = 64 << 10
	maxBatch = 500 << 10 // the server takes 1 MiB at a time
)

// destination takes a batch of lines, all of it or none.
type destination interface {
	deliver(ctx context.Context, batch []byte) error
}

type fileOut string

func (f fileOut) deliver(_ context.Context, batch []byte) error {
	file, err := os.OpenFile(string(f), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(batch)
	return errors.Join(err, file.Close())
}

type sender struct {
	url, token string
	client     *http.Client
}

func (s *sender) deliver(ctx context.Context, batch []byte) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(batch))
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+s.token)
	response, err := s.client.Do(r)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answered %s", response.Status)
	}
	var answer struct{ Skipped int }
	if err := json.NewDecoder(io.LimitReader(response.Body, maxLine)).Decode(&answer); err == nil && answer.Skipped > 0 {
		slog.Warn("the server could not read some lines", "skipped", answer.Skipped)
	}
	return nil
}

// position is where to start reading after a restart.
type position struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// tail follows the audit log through rotation. It moves on only once a batch is
// delivered, so nothing is lost while the server is away, for as long as the
// audit log still holds it.
type tail struct {
	path, state string
	assembler   *audit.Assembler
	to          destination

	file    *os.File
	offset  int64 // read up to here
	waiting []byte
	saved   position
}

func newTail(path, state string, assembler *audit.Assembler, to destination) (*tail, error) {
	t := &tail{path: path, state: state, assembler: assembler, to: to}
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(state)
	if err == nil {
		err = json.Unmarshal(b, &t.saved)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// The first run starts at the end: old records can't be tied to processes.
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		return t, t.open(path, info.Size())
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", state, err)
	}
	// The log may have been rotated while the collector was stopped.
	for _, name := range []string{path, path + ".1"} {
		if info, err := os.Stat(name); err == nil && inode(info) == t.saved.Inode && info.Size() >= t.saved.Offset {
			return t, t.open(name, t.saved.Offset)
		}
	}
	slog.Warn("the audit log was replaced, reading it from the start. Some events may be missing", "file", path)
	return t, t.open(path, 0)
}

func inode(info fs.FileInfo) uint64 {
	if s, ok := info.Sys().(*syscall.Stat_t); ok {
		return s.Ino
	}
	return 0
}

func (t *tail) open(name string, offset int64) error {
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	if t.file != nil {
		t.file.Close()
	}
	t.file, t.offset = file, offset
	return nil
}

// poll delivers everything written since the last one.
func (t *tail) poll(ctx context.Context) error {
	if err := t.send(ctx); err != nil {
		return err
	}
	read, err := t.read(ctx)
	if err != nil {
		return err
	}
	if read > 0 {
		return nil
	}
	// The log is quiet, so unfinished events are as complete as they will get.
	for _, line := range t.assembler.Flush() {
		t.add(line)
	}
	if err := t.send(ctx); err != nil {
		return err
	}
	current, err := os.Stat(t.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	opened, err := t.file.Stat()
	if err != nil {
		return err
	}
	switch {
	case !os.SameFile(current, opened):
		return t.open(t.path, 0)
	case current.Size() < t.offset:
		t.offset = 0 // emptied in place
	}
	return nil
}

func (t *tail) add(line audit.Line) {
	t.waiting = append(append(t.waiting, line.JSON()...), '\n')
}

// read takes every complete line, delivering as batches fill.
func (t *tail) read(ctx context.Context) (lines int, err error) {
	if _, err := t.file.Seek(t.offset, io.SeekStart); err != nil {
		return 0, err
	}
	r := bufio.NewReaderSize(t.file, maxLine)
	long := false
	var skipped int64
	for {
		part, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			long, skipped = true, skipped+int64(len(part))
			continue
		}
		if errors.Is(err, io.EOF) {
			break // an unfinished line is read again once it is complete
		}
		if err != nil {
			return lines, err
		}
		if !long {
			for _, line := range t.assembler.Add(string(bytes.TrimRight(part, "\r\n")), t.offset) {
				t.add(line)
			}
		}
		t.offset += skipped + int64(len(part))
		long, skipped = false, 0
		lines++
		if len(t.waiting) >= maxBatch {
			if err := t.send(ctx); err != nil {
				return lines, err
			}
		}
	}
	return lines, t.send(ctx)
}

// send delivers what is waiting, then remembers how far that reaches.
func (t *tail) send(ctx context.Context) error {
	if len(t.waiting) > 0 {
		if err := t.to.deliver(ctx, t.waiting); err != nil {
			return err
		}
		t.waiting = t.waiting[:0]
	}
	info, err := t.file.Stat()
	if err != nil {
		return err
	}
	now := position{Inode: inode(info), Offset: t.offset}
	if start, waiting := t.assembler.Waiting(); waiting {
		now.Offset = min(start, t.offset)
	}
	if now == t.saved {
		return nil
	}
	b, err := json.Marshal(now)
	if err != nil {
		return err
	}
	if err := os.WriteFile(t.state+".new", b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(t.state+".new", t.state); err != nil {
		return err
	}
	t.saved = now
	return nil
}
