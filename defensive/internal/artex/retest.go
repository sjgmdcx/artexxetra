package artex

import (
	"context"
	"errors"
	"strconv"
	"time"
)

// Retest is ARTEX's latest check of whether a finding still works. A person
// starts it in ARTEX. We only read what came of it.
type Retest struct {
	ID       int64
	Status   string // pending, running, completed, failed or stopped
	Verdict  string // reproduced, fixed or inconclusive, or "" when none was saved
	Started  time.Time
	Finished time.Time // zero while it runs
}

// Retest returns the newest retest of a finding, or nil when there is none.
func (c *Client) Retest(ctx context.Context, findingID string) (*Retest, error) {
	if n, err := strconv.ParseUint(findingID, 10, 63); err != nil || n == 0 {
		return nil, errors.New("the ARTEX finding must be a number")
	}
	var body struct {
		Retests []struct {
			ID         int64  `json:"id"`
			Status     string `json:"status"`
			Verdict    string `json:"verdict"`
			CreatedAt  string `json:"created_at"`
			StartedAt  string `json:"started_at"`
			FinishedAt string `json:"finished_at"`
		} `json:"retests"`
	}
	if err := c.get(ctx, "/api/exploration/findings/"+findingID+"/retests", nil, &body); err != nil {
		return nil, err
	}
	var latest *Retest
	for _, r := range body.Retests {
		if latest != nil && r.ID < latest.ID {
			continue
		}
		started := parseTime(r.StartedAt)
		if started.IsZero() {
			started = parseTime(r.CreatedAt)
		}
		latest = &Retest{ID: r.ID, Status: text(r.Status), Verdict: text(r.Verdict), Started: started, Finished: parseTime(r.FinishedAt)}
	}
	return latest, nil
}
