// Package respond answers detections without a person, where a person has said a
// rule may. It goes no further than a block that ends by itself.
package respond

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const (
	// MaxMinutes is the longest a block made without a person lasts.
	MaxMinutes = 24 * 60
	// DefaultLimit is how many blocks an hour are made without a person.
	DefaultLimit = 10
	// DefaultDryRun is how long a rule is tried before it may block by itself.
	DefaultDryRun = 24 * time.Hour
	// fresh is how recent activity must be to be answered, so that loading an old
	// log blocks no one.
	fresh = 15 * time.Minute
	every = 5 * time.Second
)

// Policy answers detections.
type Policy struct {
	Store *store.Store
	Keep  []netip.Prefix // as given with -never-block
	Limit int            // blocks an hour
}

// Run applies the policy until the context ends.
func (p Policy) Run(ctx context.Context) {
	for {
		if err := p.Apply(store.By(ctx, "automatic policy")); err != nil && ctx.Err() == nil {
			slog.Error("could not apply the response policy", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		case <-p.Store.NewAlerts():
		}
	}
}

// Apply answers what has been noticed since each policy was set.
func (p Policy) Apply(ctx context.Context) error {
	policies, err := p.Store.Policies(ctx)
	if err != nil {
		return err
	}
	var failed []error
	for _, policy := range policies {
		if policy.Mode == store.PolicyNotify {
			continue
		}
		since := time.Now().Add(-fresh)
		// Logs keep whole seconds, so activity in the second the policy was set counts.
		if set := policy.Since.Truncate(time.Second); set.After(since) {
			since = set
		}
		found, err := p.Store.DetectionsOf(ctx, policy.Rule, since)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		for _, d := range found {
			source, err := block.Source(store.ActorOf(d))
			if err != nil {
				continue // an account or a machine, not an address to block
			}
			if err := p.answer(ctx, policy, source); err != nil {
				failed = append(failed, fmt.Errorf("answer %s: %w", policy.Rule, err))
			}
		}
	}
	return errors.Join(failed...)
}

// answer decides about one source, once in each length of the block.
func (p Policy) answer(ctx context.Context, policy store.Policy, source netip.Prefix) error {
	length := time.Duration(policy.Minutes) * time.Minute
	d := store.Decision{Rule: policy.Rule, Source: block.Name(source)}
	done, err := p.Store.DecidedSince(ctx, d.Rule, d.Source, time.Now().Add(-length))
	if err != nil || done {
		return err
	}
	guard, err := block.NewGuard(ctx, p.Store, p.Keep)
	if err != nil {
		return err
	}
	why, err := guard.Never(source)
	if err != nil {
		return err
	}
	if why != "" {
		d.Outcome, d.Detail = store.DecidedHeld, why
		return p.Store.Decide(ctx, d)
	}
	mode := policy.Mode
	if mode == store.PolicyAct {
		doubt, err := p.doubt(ctx, policy, source)
		if err != nil {
			return err
		}
		if doubt != "" {
			mode, d.Detail = store.PolicyAsk, doubt
		}
	}
	switch mode {
	case store.PolicyDry:
		d.Outcome = store.DecidedWould
	case store.PolicyAsk:
		_, taken, err := p.Store.Propose(ctx, store.Proposal{Kind: store.ProposeBlock, Source: d.Source, Seconds: int(length.Seconds()),
			Reason: "Rule " + policy.Rule + " fired", Proposer: "policy for " + policy.Rule})
		if err != nil {
			return err
		}
		d.Outcome = store.DecidedAsk
		if !taken {
			d.Outcome, d.Detail = store.DecidedHeld, "Too many proposals from this rule are waiting."
		}
	case store.PolicyAct:
		added, err := p.Store.AddBlock(ctx, d.Source, "Automatic: rule "+policy.Rule, length)
		if err != nil || !added {
			return err // false means it is blocked already
		}
		d.Outcome = store.DecidedBlock
	}
	return p.Store.Decide(ctx, d)
}

// doubt says why a person should be asked in place of blocking.
func (p Policy) doubt(ctx context.Context, policy store.Policy, source netip.Prefix) (string, error) {
	wrong, err := p.Store.FalseAlarmsSince(ctx, policy.Rule, policy.Since)
	if err != nil || wrong > 0 {
		return "An alert from this rule has been closed as a false alarm since it was let block.", err
	}
	use, err := p.Store.UseOf(ctx, source)
	if err != nil || use.SignedIn > 0 {
		return "Accounts have signed in from this address in the last 7 days.", err
	}
	made, err := p.Store.BlockedSince(ctx, time.Now().Add(-time.Hour))
	if err != nil || made >= p.Limit {
		return fmt.Sprintf("The limit of %d automatic blocks an hour is reached.", p.Limit), err
	}
	return "", nil
}
