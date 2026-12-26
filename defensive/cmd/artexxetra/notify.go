package main

import (
	"context"
	"errors"
	"flag"
	"fmt"

	"github.com/sjgmdcx/artexxetra/defensive/internal/notify"
)

// testNotify sends a test message to each channel, and says which arrived.
func testNotify(args []string) error {
	flags := flag.NewFlagSet("test-notify", flag.ContinueOnError)
	file := flags.String("notify", "", "file naming where alerts are sent")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *file == "" || flags.NArg() != 0 {
		return errors.New("usage: artexxetra test-notify -notify FILE")
	}
	c, err := notify.Load(*file)
	if err != nil {
		return err
	}
	failed := 0
	for _, ch := range c.Channels {
		if err := ch.Send(context.Background(), notify.Sample(c.Console)); err != nil {
			fmt.Printf("%s: failed, %v\n", ch.Name, err)
			failed++
		} else {
			fmt.Printf("%s: sent\n", ch.Name)
		}
	}
	if failed > 0 {
		return errors.New("some channels failed")
	}
	return nil
}
