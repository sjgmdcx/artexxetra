package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/hunt"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// runHunt searches the stored events and prints what it found.
func runHunt(args []string) error {
	flags := flag.NewFlagSet("hunt", flag.ContinueOnError)
	file := flags.String("file", "", "indicators to search for, one to a line")
	feeds := flags.Bool("intel", false, "search for the stored threat intelligence too")
	marks := flags.Bool("marks", false, "search for names known from ARTEX too")
	back := flags.Int("days", 30, "how many days back to search")
	data := flags.String("data", "data", "directory for collected data")
	if err := flags.Parse(args); err != nil {
		return err
	}
	text := strings.Join(flags.Args(), "\n")
	if *file != "" {
		f, err := os.Open(*file)
		if err != nil {
			return err
		}
		defer f.Close()
		lines, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err != nil {
			return err
		}
		text += "\n" + string(lines)
	}
	if *back < 1 {
		return errors.New("-days must be at least 1")
	}
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()
	indicators, refused, err := hunt.Gather(ctx, db, text, *feeds, *marks)
	switch {
	case err != nil:
		return err
	case len(refused) > 0:
		return fmt.Errorf("can't search for %q", refused[0])
	case len(indicators) == 0:
		return errors.New("give indicators, -file, -intel or -marks")
	case len(indicators) > hunt.MaxIndicators:
		return fmt.Errorf("that is %d indicators, and one hunt takes %d", len(indicators), hunt.MaxIndicators)
	}
	now := time.Now()
	result, err := hunt.Run(ctx, db, indicators, now.AddDate(0, 0, -*back), now.Add(time.Minute), nil)
	if err != nil {
		return err
	}
	fmt.Printf("Verdict: %s\nSearched %d events for %d indicators.\n", result.Verdict, result.Searched, result.Looked)
	for _, h := range result.Hits {
		fmt.Printf("\n%s: %s (%s)\n  %d events, %s to %s\n", h.Level, h.Value, h.Why, h.Events,
			h.First.Format(time.RFC3339), h.Last.Format(time.RFC3339))
		for _, example := range h.Examples {
			// Logs hold what strangers sent, so keep it from driving the terminal.
			fmt.Printf("  %q\n", example)
		}
	}
	if len(result.Gaps) > 0 {
		fmt.Println("\nWhat the logs could not show:")
		for _, gap := range result.Gaps {
			fmt.Println("  " + gap)
		}
	}
	return nil
}
