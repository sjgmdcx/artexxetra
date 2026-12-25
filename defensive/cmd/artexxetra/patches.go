package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/sjgmdcx/artexxetra/defensive/internal/patch"
)

// patches prints what to patch first on one machine.
func patches(args []string) error {
	flags := flag.NewFlagSet("patches", flag.ContinueOnError)
	file := flags.String("packages", "", "file listing the installed packages")
	ecosystem := flags.String("ecosystem", "", "the distribution as OSV names it, such as Alpine:v3.24 or Debian:13")
	outside := flags.String("reachable", "", "packages an outsider can reach, separated by commas, such as nginx,openssh")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *file == "" || *ecosystem == "" {
		return errors.New("give -packages and -ecosystem")
	}
	f, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer f.Close()
	installed, err := patch.Installed(f)
	if err != nil {
		return fmt.Errorf("%s: %w", *file, err)
	}
	var reachable []string
	for _, name := range strings.Split(*outside, ",") {
		if name = strings.TrimSpace(name); name != "" {
			reachable = append(reachable, name)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	items, warnings, err := patch.NewSource().Rank(ctx, *ecosystem, installed, reachable)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Println("WARNING", w)
	}
	// A misspelt name would quietly rank a reachable program as safe.
	for _, name := range reachable {
		found := false
		for _, p := range installed {
			found = found || p.Name == name
		}
		if !found {
			fmt.Printf("WARNING %s is not in the list of packages. Use the name it is built from.\n", name)
		}
	}
	if len(items) == 0 {
		fmt.Printf("No known flaws in %d packages. Check that -ecosystem is right, because a wrong one finds nothing too.\n", len(installed))
		return nil
	}
	for i, item := range items {
		fix := "no patch yet"
		if item.Fixed != "" {
			fix = "fixed in " + item.Fixed
		}
		more := ""
		if item.Flaws > 1 {
			more = fmt.Sprintf(", and %d more flaws", item.Flaws-1)
		}
		// Text from outside is quoted, so that it can't write to the terminal.
		fmt.Printf("%d. %s %s: %s (%+q, %+q%s)\n", i+1, item.Name, item.Version, item.Why, item.CVE, fix, more)
	}
	return nil
}
