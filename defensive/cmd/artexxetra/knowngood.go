package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/sjgmdcx/artexxetra/defensive/internal/block"
	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// knownGood imports MISP warninglists of shared services, or removes one.
func knownGood(args []string) error {
	flags := flag.NewFlagSet("known-good", flag.ContinueOnError)
	data := flags.String("data", "data", "directory for collected data")
	remove := flags.String("remove", "", "name of an imported list to remove")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if (*remove == "") == (flags.NArg() == 0) {
		return errors.New("give the list.json files to import, or -remove with the name of a list")
	}
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()
	if *remove != "" {
		return db.SetShared(commandLine(), *remove, nil)
	}
	for _, path := range flags.Args() {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		name, prefixes, err := block.ReadWarninglist(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := db.SetShared(commandLine(), name, prefixes); err != nil {
			return err
		}
		// %q keeps a name from a downloaded file from steering the terminal.
		fmt.Printf("%q: %d addresses and networks are now never blocked\n", name, len(prefixes))
	}
	return nil
}
