package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/sjgmdcx/artexxetra/defensive/internal/artex"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// importRun copies one finished ARTEX task into the store. It is a command, not
// part of the API, so the running service never holds the ARTEX access token.
func importRun(args []string) error {
	flags := flag.NewFlagSet("import-run", flag.ExitOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: artexxetra import-run [flags] <ARTEX task number>")
		flags.PrintDefaults()
	}
	data := flags.String("data", "data", "directory for collected data")
	artexURL := flags.String("artex-url", os.Getenv("ARTEXXETRA_ARTEX_URL"), "address of the separate ARTEX service")
	flags.Parse(args)
	if flags.NArg() != 1 {
		flags.Usage()
		return errors.New("give one ARTEX task number, after any flags")
	}

	client, err := artex.New(*artexURL)
	if err != nil {
		return err
	}
	if err := client.SetToken(os.Getenv("ARTEXXETRA_ARTEX_TOKEN")); err != nil {
		return fmt.Errorf("%w. Set ARTEXXETRA_ARTEX_TOKEN", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	run, err := client.Run(ctx, flags.Arg(0))
	if err != nil {
		return err
	}
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.SaveRun(ctx, run); err != nil {
		return err
	}
	fmt.Printf("Imported task %s: %d actions, %d requests, %d findings\n", run.TaskID, len(run.Actions), len(run.Requests), len(run.Findings))
	for _, warning := range run.Warnings {
		fmt.Println("Warning:", warning)
	}
	return nil
}
