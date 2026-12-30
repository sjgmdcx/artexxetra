package main

import (
	"context"
	"errors"
	"flag"
	"fmt"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// machineToken gives a machine its own token, which its firewall sends with
// requests for the block list. The token is shown once and only a hash is kept.
func machineToken(args []string) error {
	flags := flag.NewFlagSet("machine-token", flag.ContinueOnError)
	data := flags.String("data", "data", "directory for collected data")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("usage: artexxetra machine-token [-data dir] MACHINE")
	}
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()
	token, err := db.AddMachineToken(context.Background(), flags.Arg(0))
	if err != nil {
		return err
	}
	fmt.Println(token)
	return nil
}
