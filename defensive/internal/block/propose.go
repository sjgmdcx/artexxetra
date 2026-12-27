package block

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// Check reads a proposed response, and writes its source as we write it. It
// returns why it may not be made now, or "". It is asked when the response is
// proposed, and again when it is approved.
func Check(ctx context.Context, s *store.Store, keep []netip.Prefix, serves func(site string) bool, p *store.Proposal) (string, error) {
	stop, err := s.Stopped(ctx)
	if err != nil {
		return "", err
	}
	p.Reason = strings.TrimSpace(p.Reason)
	switch {
	case stop != nil:
		return StoppedReason, nil
	case p.Reason == "" || len(p.Reason) > 300:
		return "Say why, in up to 300 characters.", nil
	}
	switch p.Kind {
	case store.ProposeBlock, store.ProposeChallenge:
		source, err := Source(p.Source)
		if err != nil {
			return err.Error(), nil
		}
		if p.Seconds < 60 || p.Length() > MaxLength {
			return "A block lasts from 1 minute to 30 days.", nil
		}
		p.Source, p.Machine, p.Account = Name(source), "", ""
		guard, err := NewGuard(ctx, s, keep)
		if err != nil {
			return "", err
		}
		return guard.Never(source)
	}
	if p.Seconds < 60 || p.Length() > MaxContain {
		return "It lasts from 1 minute to 7 days.", nil
	}
	p.Source = ""
	machines, err := s.SenderNames(ctx)
	if err != nil {
		return "", err
	}
	return Refusal(p.Kind, p.Machine, p.Account, slices.Contains(machines, p.Machine), serves(p.Machine)), nil
}

// Seconds turns the minutes a caller asked for into a proposal's length, without
// overflowing on a silly number.
func Seconds(minutes int) int {
	return int((time.Duration(max(min(minutes, 1_000_000), 0)) * time.Minute).Seconds())
}
