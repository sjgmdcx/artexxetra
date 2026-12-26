package main

import (
	"context"
	"flag"
	"os"

	"github.com/sjgmdcx/artexxetra/defensive/internal/scorecard"
)

// score replays labelled logs through the rules and prints what was caught,
// missed and wrongly flagged. It uses its own temporary database.
func score(args []string) error {
	flags := flag.NewFlagSet("scorecard", flag.ContinueOnError)
	cases := flags.String("cases", "defensive/internal/scorecard/testdata", "directory holding cases.json and its logs")
	if err := flags.Parse(args); err != nil {
		return err
	}
	results, err := scorecard.Run(context.Background(), os.DirFS(*cases))
	if err != nil {
		return err
	}
	return scorecard.Write(os.Stdout, results)
}
