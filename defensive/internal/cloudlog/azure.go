package cloudlog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// azureRecord is what is read from one Azure Activity log record, as Azure
// Monitor exports it in JSON lines. The parameters of a call are never read.
type azureRecord struct {
	Time      string `json:"time"`
	Operation string `json:"operationName"`
	Result    string `json:"resultType"`
	Caller    string `json:"caller"`
	Address   string `json:"callerIpAddress"`
	Identity  struct {
		Claims struct {
			UPN   string `json:"upn"`
			Name  string `json:"name"`
			AppID string `json:"appid"`
		} `json:"claims"`
	} `json:"identity"`
	Properties struct {
		StatusCode string `json:"statusCode"`
	} `json:"properties"`
}

// ParseAzure reads one Azure Activity log record. The caller sets the event's
// Host to the name of the subscription. Errors never quote the line.
//
// The start of each operation is left out, because its end is kept. An
// operation that Azure carried out itself has no address, so no rule takes it
// for a new place.
func ParseAzure(text string) (event.Event, error) {
	var r azureRecord
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return event.Event{}, errors.New("not an Azure Activity log record in one JSON object")
	}
	at, err := time.Parse(time.RFC3339, r.Time)
	if err != nil || r.Operation == "" {
		return event.Event{}, errors.New("time or operationName is missing")
	}
	if r.Result == "Start" {
		return event.Event{}, event.LeftOut("left out: the start of an operation")
	}
	user := r.Caller
	for _, next := range []string{r.Identity.Claims.UPN, r.Identity.Claims.AppID, r.Identity.Claims.Name, "unknown"} {
		if user == "" {
			user = next
		}
	}
	c := &event.Cloud{Action: clean("azure:" + r.Operation), Result: event.Success}
	switch status := r.Properties.StatusCode; {
	case status == "Forbidden" || status == "Unauthorized":
		c.Result = event.Denied
	case r.Result == "Failure":
		c.Result = event.Failure
	}
	c.Error = clean(r.Properties.StatusCode)
	e := event.Event{Time: at.UTC(), Kind: event.KindCloud, User: clean(user), Cloud: c}
	if a, err := netip.ParseAddr(r.Address); err == nil {
		e.Source = a.Unmap().WithZone("")
	}
	return e, nil
}
