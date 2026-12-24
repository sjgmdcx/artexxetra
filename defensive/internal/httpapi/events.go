package httpapi

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

type eventPage struct {
	Events []event.Event `json:"events"`
	Next   string        `json:"next,omitempty"` // pass as before to get the next page
}

func (cfg Config) events(w http.ResponseWriter, r *http.Request) {
	q, err := eventQuery(r.URL.Query())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	found, err := cfg.Store.Search(r.Context(), q)
	if err != nil {
		serverError(w, err)
		return
	}
	page := eventPage{Events: found}
	if len(found) == q.Limit {
		last := found[len(found)-1]
		page.Next = fmt.Sprintf("%d-%d", last.Time.UnixMicro(), last.ID)
	}
	writeJSON(w, http.StatusOK, page)
}

func (cfg Config) logs(w http.ResponseWriter, r *http.Request) {
	logs, err := cfg.Store.Logs(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func (cfg Config) runs(w http.ResponseWriter, r *http.Request) {
	runs, err := cfg.Store.Runs(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (cfg Config) detections(w http.ResponseWriter, r *http.Request) {
	detections, err := cfg.Store.Detections(r.Context(), store.MaxResults)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detections)
}

func serverError(w http.ResponseWriter, err error) {
	slog.Error("request failed", "error", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Something went wrong. The service log says what."})
}

func eventQuery(v url.Values) (store.Query, error) {
	q := store.Query{Host: v.Get("host"), Path: v.Get("path"), User: v.Get("account"), Kind: event.Kind(v.Get("kind")), Limit: 100}
	for name, into := range map[string]*time.Time{"from": &q.From, "to": &q.To} {
		if text := v.Get(name); text != "" {
			t, err := time.Parse(time.RFC3339, text)
			if err != nil {
				return q, fmt.Errorf("%s must be a time such as 2026-12-24T18:00:00Z", name)
			}
			*into = t
		}
	}
	if text := v.Get("source"); text != "" {
		var err error
		if strings.Contains(text, "/") {
			q.Source, err = netip.ParsePrefix(text)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(text); err == nil {
				a = a.Unmap().WithZone("")
				q.Source = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil {
			return q, errors.New("source must be an address or a network such as 192.0.2.0/24")
		}
	}
	if text := v.Get("limit"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > store.MaxResults {
			return q, fmt.Errorf("limit must be from 1 to %d", store.MaxResults)
		}
		q.Limit = n
	}
	if text := v.Get("before"); text != "" {
		at, id, _ := strings.Cut(text, "-")
		micros, err1 := strconv.ParseInt(at, 10, 64)
		n, err2 := strconv.ParseInt(id, 10, 64)
		if err1 != nil || err2 != nil {
			return q, errors.New("before must be the next value of an earlier page")
		}
		q.BeforeTime, q.BeforeID = time.UnixMicro(micros), n
	}
	return q, nil
}
