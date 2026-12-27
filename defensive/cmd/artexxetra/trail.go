package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/store"
)

// commandLine says who ran a command, for the record of actions.
func commandLine() context.Context {
	name := "unknown"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	return store.By(context.Background(), "command line, user "+name)
}

// trail checks the record of actions, and prints it.
func trail(args []string) error {
	flags := flag.NewFlagSet("trail", flag.ContinueOnError)
	data := flags.String("data", "data", "directory for collected data")
	last := flags.Int("last", 20, "how many of the latest actions to print")
	seen := flags.String("seen", "", "an entry noted earlier, as NUMBER:HASH, that must still be there")
	if err := flags.Parse(args); err != nil {
		return err
	}
	var id int64
	var hash string
	if *seen != "" {
		number, rest, ok := strings.Cut(*seen, ":")
		n, err := strconv.ParseInt(number, 10, 64)
		if !ok || err != nil || n < 1 {
			return errors.New("-seen looks like 12:5f0c...")
		}
		id, hash = n, rest
	}
	db, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer db.Close()
	t, err := db.CheckTrail(context.Background(), *last, id, hash)
	if err != nil {
		return err
	}
	for i := len(t.Latest) - 1; i >= 0; i-- {
		e := t.Latest[i]
		// %q keeps text from logs from steering the terminal.
		fmt.Printf("%d %s %q %q %q %q\n", e.ID, e.At.Format(time.RFC3339), e.Actor, e.Action, e.Subject, e.Detail)
	}
	if t.Problem != "" {
		return errors.New("the record has been altered. " + t.Problem)
	}
	fmt.Printf("%d actions, all as recorded. Latest: %d:%s\n", t.Count, t.Count, t.Head)
	return nil
}
