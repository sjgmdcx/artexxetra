package detect

import (
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Marked returns the known ARTEX mark that an event carries, in words, and
// whether it is the name of a file on a web server.
func Marked(e event.Event) (mark string, file, ok bool) {
	r := store.Record{Source: e.Source, User: e.User}
	if e.Web != nil {
		r.Path, r.Query, r.UserAgent = e.Web.Path, e.Web.Query, e.Web.UserAgent
	}
	kinds := []string{markFile, markAgent, markText}
	if e.Kind == event.KindApp {
		kinds = []string{markAccount}
	} else if e.Web == nil {
		return "", false, false
	}
	for _, kind := range kinds {
		if mark, ok := (Rule{Kind: kind}).marked(r); ok {
			return mark, kind == markFile, true
		}
	}
	return "", false, false
}
