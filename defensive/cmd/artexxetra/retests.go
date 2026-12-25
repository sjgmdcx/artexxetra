package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// importRetests reads the latest retest of each finding of an imported run. It
// starts none.
func importRetests(args []string) error {
	flags := flag.NewFlagSet("import-retests", flag.ContinueOnError)
	data := flags.String("data", "data", "directory for collected data")
	artexURL := flags.String("artex-url", os.Getenv("ARTEXXETRA_ARTEX_URL"), "address of the separate ARTEX service")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("usage: artexxetra import-retests [flags] <ARTEX task number>")
	}
	client, err := artex.New(*artexURL)
	if err != nil {
		return err
	}
	if err := client.SetToken(os.Getenv("ARTEXXETRA_ARTEX_TOKEN")); err != nil {
		return fmt.Errorf("%w. Set ARTEXXETRA_ARTEX_TOKEN", err)
	}
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	run, findings, err := db.RunFindings(ctx, client.URL(), flags.Arg(0))
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("import the task first, with import-run")
	}
	if err != nil {
		return err
	}
	saved := 0
	for _, finding := range findings {
		retest, err := client.Retest(ctx, finding)
		if err != nil {
			return fmt.Errorf("finding %q: %w", finding, err)
		}
		if retest == nil {
			continue
		}
		if err := db.SaveRetest(ctx, run, finding, *retest); err != nil {
			return err
		}
		saved++
	}
	fmt.Printf("Read retests for %d of %d findings.\n", saved, len(findings))
	return nil
}
