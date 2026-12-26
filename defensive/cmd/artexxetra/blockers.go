package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// blocker adds, removes or lists the programs that may read the blocks to
// enforce them, such as CrowdSec bouncers.
func blocker(command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	data := flags.String("data", "data", "directory for collected data")
	if err := flags.Parse(args); err != nil {
		return err
	}
	list := command == "blockers"
	if list && flags.NArg() != 0 || !list && (flags.NArg() != 1 || !senderName.MatchString(flags.Arg(0))) {
		if list {
			return errors.New("usage: artexxetra blockers [-data dir]")
		}
		return fmt.Errorf("usage: artexxetra %s [-data dir] NAME", command)
	}
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()

	ctx, name := context.Background(), flags.Arg(0)
	switch command {
	case "blockers":
		all, err := db.Blockers(ctx)
		if err != nil {
			return err
		}
		for _, b := range all {
			asked := "has not asked yet"
			if !b.Asked.IsZero() {
				asked = "last asked " + b.Asked.Format(time.RFC3339)
			}
			fmt.Printf("%s: %s\n", b.Name, asked)
		}
	case "remove-blocker":
		done, err := db.RemoveBlocker(ctx, name)
		if err == nil && !done {
			err = errors.New("there is no blocker called " + name)
		}
		return err
	default:
		key, err := db.AddBlocker(ctx, name)
		if err != nil {
			return err
		}
		fmt.Printf("Key for %s, shown once. Put it in that blocker's configuration only:\n%s\n", name, key)
	}
	return nil
}
