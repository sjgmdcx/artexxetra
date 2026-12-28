package httpapi

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/hunt"
)

const (
	huntLongest = 5 * time.Minute
	maxHunt     = 128 << 10
	maxDays     = 3650
)

// One hunt reads every stored event, so only one runs at a time.
var hunting sync.Mutex

func (cfg Config) runHunt(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Indicators string `json:"indicators"`
		Feeds      bool   `json:"feeds"`
		Marks      bool   `json:"marks"`
		Days       int    `json:"days"`
	}
	if !readJSONUpTo(w, r, &in, maxHunt) {
		return
	}
	if in.Days < 1 || in.Days > maxDays {
		badRequest(w, fmt.Sprintf("Search between 1 and %d days.", maxDays))
		return
	}
	indicators, refused, err := hunt.Gather(r.Context(), cfg.Store, in.Indicators, in.Feeds, in.Marks)
	switch {
	case err != nil:
		serverError(w, err)
		return
	case len(refused) > 0:
		badRequest(w, fmt.Sprintf("Can't search for %q. Give an address, a network no wider than /16, a domain, a path starting with / or agent: and a name.", refused[0]))
		return
	case len(indicators) == 0:
		badRequest(w, "There is nothing to search for. Type an indicator, or tick a source that has some.")
		return
	case len(indicators) > hunt.MaxIndicators:
		badRequest(w, fmt.Sprintf("That is %d indicators. One hunt takes %d.", len(indicators), hunt.MaxIndicators))
		return
	}
	if !hunting.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "A hunt is already running. Try again when it has finished."})
		return
	}
	defer hunting.Unlock()
	// Reading everything can take longer than the server gives other requests.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(huntLongest)); err != nil {
		serverError(w, err)
		return
	}
	now := time.Now()
	result, err := hunt.Run(r.Context(), cfg.Store, indicators, now.AddDate(0, 0, -in.Days), now.Add(time.Minute), nil)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
