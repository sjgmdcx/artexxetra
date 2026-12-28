package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/sjgmdcx/artexxetra/defensive/internal/detect"
	"github.com/sjgmdcx/artexxetra/defensive/internal/sigma"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// importSigma imports Sigma rule files, switched off.
func importSigma(args []string) error {
	flags := flag.NewFlagSet("import-sigma", flag.ContinueOnError)
	data := flags.String("data", "data", "directory for collected data")
	check := flags.Bool("check", false, "say which files can be imported, and import nothing")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() == 0 {
		return errors.New("give the rule files to import")
	}
	var db *store.Store
	if !*check {
		var err error
		if db, err = store.Open(*data); err != nil {
			return err
		}
		defer db.Close()
	}
	read, refused := 0, 0
	for _, path := range flags.Args() {
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rule, err := sigma.Parse(string(source))
		id := ""
		if err == nil && !*check {
			id, err = detect.ImportSigma(commandLine(), db, string(source))
		}
		// %q keeps text from a downloaded file from steering the terminal.
		if err != nil {
			refused++
			fmt.Printf("%q: not imported: %q\n", path, err.Error())
			continue
		}
		read++
		if !*check {
			fmt.Printf("%q: imported as %s, switched off\n", path, id)
		}
		for _, warning := range rule.Warnings {
			fmt.Printf("%q: %q\n", path, warning)
		}
	}
	did := "imported"
	if *check {
		did = "can be imported"
	}
	fmt.Printf("%d %s, %d refused\n", read, did, refused)
	return nil
}
