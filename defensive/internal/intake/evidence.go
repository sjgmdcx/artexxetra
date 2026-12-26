package intake

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/sjgmdcx/artexxetra/defensive/internal/mask"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const (
	maxEvidence = 4 << 20
	maxRows     = 3000
	maxText     = 2000
)

// wanted lists what the machine is asked about, as lines for the script:
// "collect ID", then "file ID PATH" for each file.
func (cfg Config) wanted(w http.ResponseWriter, r *http.Request, sender string) {
	err := cfg.Store.WantEvidence(r.Context(), sender)
	var asked []store.Evidence
	if err == nil {
		asked, err = cfg.Store.Unanswered(r.Context(), sender)
	}
	if err != nil {
		slog.Error("could not list the evidence wanted", "error", err)
		refuse(w, http.StatusInternalServerError, "try again later")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, e := range asked {
		fmt.Fprintf(w, "collect %d\n", e.ID)
		for _, path := range e.Paths {
			fmt.Fprintf(w, "file %d %s\n", e.ID, path)
		}
	}
}

func (cfg Config) found(w http.ResponseWriter, r *http.Request, sender string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		refuse(w, http.StatusNotFound, "nothing was asked")
		return
	}
	var c store.Collected
	body := http.MaxBytesReader(w, r.Body, maxEvidence)
	if err := json.NewDecoder(body).Decode(&c); err != nil {
		refuse(w, http.StatusBadRequest, "send the evidence as JSON of up to 4 MiB")
		return
	}
	io.Copy(io.Discard, body)
	tidy(&c)
	saved, err := cfg.Store.SaveEvidence(r.Context(), id, sender, c)
	switch {
	case err != nil:
		slog.Error("could not store evidence", "from", sender, "error", err)
		refuse(w, http.StatusInternalServerError, "try again later")
	case !saved:
		refuse(w, http.StatusConflict, "that was not asked of this machine, or is already answered")
	default:
		answer(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// tidy bounds what is kept, and masks secrets given on command lines.
func tidy(c *store.Collected) {
	short := func(texts ...*string) {
		for _, t := range texts {
			if runes := []rune(*t); len(runes) > maxText {
				*t = string(runes[:maxText])
			}
		}
	}
	c.Processes = c.Processes[:min(len(c.Processes), maxRows)]
	c.Sockets = c.Sockets[:min(len(c.Sockets), maxRows)]
	c.Files = c.Files[:min(len(c.Files), maxRows)]
	for i := range c.Processes {
		p := &c.Processes[i]
		p.Command = mask.Text(p.Command)
		short(&p.PID, &p.Parent, &p.Name, &p.Path, &p.Command, &p.User, &p.Started, &p.OnDisk)
	}
	for i := range c.Sockets {
		s := &c.Sockets[i]
		short(&s.PID, &s.Protocol, &s.Local, &s.LocalPort, &s.Remote, &s.RemotePort, &s.State)
	}
	for i := range c.Files {
		f := &c.Files[i]
		short(&f.Path, &f.Size, &f.User, &f.Mode, &f.Modified, &f.SHA256)
	}
}
