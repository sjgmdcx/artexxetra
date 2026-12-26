package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/intel"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

const every = time.Hour

// importIntel stores the indicators of a STIX bundle.
func importIntel(args []string) error {
	flags := flag.NewFlagSet("import-intel", flag.ContinueOnError)
	file := flags.String("file", "", "STIX 2.1 bundle, such as a MISP or OpenCTI export")
	data := flags.String("data", "data", "directory for collected data")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("give -file")
	}
	f, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer f.Close()
	feed, err := intel.Read(f)
	if err != nil {
		return fmt.Errorf("%s: %w", *file, err)
	}
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()
	now := time.Now()
	if err := db.SaveIndicators(context.Background(), filepath.Base(*file), feed, now.Add(-intel.Lifetime)); err != nil {
		return err
	}
	ended := 0
	for _, i := range feed.Indicators {
		if !i.Until.After(now) {
			ended++
		}
	}
	fmt.Printf("Took %d addresses and domains, %d of them already expired. Left out %d indicators that no log can show.\n",
		len(feed.Indicators), ended, feed.Skipped)
	return nil
}

// collection reads where to sign in from the environment, so that it is not on
// the command line for other users of the machine to see.
func collection(address string) (*intel.Collection, error) {
	c, err := intel.NewCollection(address)
	if err != nil {
		return nil, err
	}
	c.Token = os.Getenv("ARTEXXETRA_TAXII_TOKEN")
	c.User, c.Password = os.Getenv("ARTEXXETRA_TAXII_USER"), os.Getenv("ARTEXXETRA_TAXII_PASSWORD")
	return c, nil
}

// follow reads a TAXII collection now, and then every hour.
func follow(ctx context.Context, db *store.Store, c *intel.Collection) {
	for {
		feed, keep, err := c.Fetch(ctx)
		if err == nil {
			err = db.SaveIndicators(ctx, c.Name(), feed, time.Now().Add(-intel.Lifetime))
		}
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			slog.Error("could not read threat indicators", "server", c.Name(), "error", err)
		default:
			keep()
			slog.Info("read threat indicators", "server", c.Name(), "taken", len(feed.Indicators), "leftOut", feed.Skipped)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
