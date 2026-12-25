package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"

	"github.com/sjgmdcx/artexxetra/defensive/internal/exposure"
)

// watchExposure checks our own domains and says what is new since last time.
func watchExposure(args []string) error {
	flags := flag.NewFlagSet("watch-exposure", flag.ContinueOnError)
	data := flags.String("data", "data", "directory for collected data")
	var domains []string
	flags.Func("domain", "a domain you own, such as example.com. Repeat it for more", func(value string) error {
		domain, err := exposure.Domain(value)
		domains = append(domains, domain)
		return err
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if len(domains) == 0 {
		return errors.New("name at least one domain you own with -domain")
	}
	file := filepath.Join(*data, "exposure.json")
	var before []exposure.Finding
	raw, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(raw, &before)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read %s: %w", file, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	now, warnings := exposure.New().Check(ctx, domains)
	fresh := exposure.Since(before, now)
	fmt.Printf("%d findings, %d new since the last check.\n", len(now), len(fresh))
	for _, f := range fresh {
		fmt.Printf("NEW %s %s %s\n", f.Kind, f.Name, f.Detail)
	}
	// Problems are repeated every time until they are gone.
	for _, f := range now {
		if f.Kind != exposure.Name && !slices.Contains(fresh, f) {
			fmt.Printf("STILL %s %s %s\n", f.Kind, f.Name, f.Detail)
		}
	}
	for _, w := range warnings {
		fmt.Println("WARNING", w)
	}
	// What a failed lookup did not show is kept, so that it is not new next time.
	if len(warnings) > 0 {
		now = append(now, exposure.Since(now, before)...)
	}
	if raw, err = json.MarshalIndent(now, "", "  "); err != nil {
		return err
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	return os.WriteFile(file, raw, 0o600)
}
