package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/report"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// readReport prints what a threat report holds. It keeps nothing: that is done
// in the console, where each indicator can be picked.
func readReport(args []string) error {
	flags := flag.NewFlagSet("read-report", flag.ContinueOnError)
	file := flags.String("file", "", "report to read, as text")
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
	text, err := io.ReadAll(io.LimitReader(f, report.MaxText+1))
	if err != nil {
		return err
	}
	if len(text) > report.MaxText {
		return errors.New("the report is over 200 KB")
	}
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()
	rules, err := detect.Rules(context.Background(), db)
	if err != nil {
		return err
	}
	found := report.Extract(string(text))
	found.Cover(rules)
	// Quoted, so that nothing in the report can drive the terminal.
	for _, i := range found.Indicators {
		mark := "check"
		if i.Sure {
			mark = "marked"
		}
		fmt.Printf("%-7s %-7s %q\n", i.Kind, mark, i.Value)
	}
	for _, t := range found.Techniques {
		fmt.Printf("%s %s: %d rules\n", t.ID, t.Name, len(t.Rules))
	}
	for _, c := range found.CVEs {
		fmt.Println(c.ID)
	}
	if found.Hashes > 0 {
		fmt.Printf("%d file hashes, which our logs don't hold\n", found.Hashes)
	}
	return nil
}
