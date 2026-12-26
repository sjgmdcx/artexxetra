package httpapi

import "net/http"

// notifications says how delivery of alerts stands. Addresses and keys stay in
// the file they are set in.
func (cfg Config) notifications(w http.ResponseWriter, r *http.Request) {
	channels, err := cfg.Store.Channels(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, channels)
}
