package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"regexp"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

var senderName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// sender adds or removes a machine that may send its logs.
func sender(command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	data := flags.String("data", "data", "directory for collected data")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 || !senderName.MatchString(flags.Arg(0)) {
		return fmt.Errorf("usage: artexxetra %s [-data dir] MACHINE", command)
	}
	name := flags.Arg(0)
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()

	if command == "remove-sender" {
		done, err := db.RemoveSender(context.Background(), name)
		if err == nil && !done {
			err = errors.New("there is no sender called " + name)
		}
		return err
	}
	token, err := db.AddSender(context.Background(), name)
	if err != nil {
		return err
	}
	fmt.Printf("Token for %s, shown once. Keep it on that machine only:\n%s\n", name, token)
	return nil
}
