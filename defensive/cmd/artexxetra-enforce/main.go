// Command artexxetra-enforce makes a machine drop what ARTEXXETRA has blocked,
// and tells ARTEXXETRA whether it worked. It runs as root on Linux with
// nftables and ss.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/enforce"
	"github.com/sjgmdcx/artexxetra/defensive/internal/intakeclient"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("artexxetra-enforce", flag.ContinueOnError)
	server := flags.String("server", "", "where ARTEXXETRA receives from other machines, such as https://artexxetra.internal:8443")
	tokenFile := flags.String("token-file", "", "file holding this machine's sender token")
	ca := flags.String("ca", "", "certificate to trust for the server, when it is not from a public authority")
	every := flags.Duration("every", 5*time.Second, "how often to apply and report")
	agent := enforce.Agent{Run: enforce.Command}
	flags.Func("keep", "address or network this machine never blocks. Repeat it for more", func(value string) error {
		p, err := netip.ParsePrefix(value)
		if a, err2 := netip.ParseAddr(value); err2 == nil {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		agent.Keep = append(agent.Keep, p)
		return err
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *every < time.Second {
		return errors.New("usage: artexxetra-enforce -server URL -token-file FILE [-ca FILE] [-every 5s] [-keep ADDRESS]")
	}
	service, err := intakeclient.New(*server, "/intake/enforce", *tokenFile, *ca)
	if err != nil {
		return err
	}
	said := map[int64]string{} // what was last logged of each block
	for {
		if err := once(ctx, service, agent, said); err != nil {
			// Blocks already made stay until they run out by themselves.
			log.Print(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(*every):
		}
	}
}

func once(ctx context.Context, service *intakeclient.Client, agent enforce.Agent, said map[int64]string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var list enforce.List
	if err := service.Do(ctx, http.MethodGet, nil, &list); err != nil {
		return fmt.Errorf("could not take the blocks: %w", err)
	}
	reports := agent.Apply(ctx, list)
	for _, r := range reports {
		if now := r.State + " " + r.Detail; said[r.ID] != now || r.Ended > 0 {
			said[r.ID] = now
			log.Printf("block %d %s, connections closed: %d. %s", r.ID, r.State, r.Ended, r.Detail)
		}
	}
	if len(reports) == 0 {
		return nil
	}
	if err := service.Do(ctx, http.MethodPost, reports, nil); err != nil {
		return fmt.Errorf("could not report: %w", err)
	}
	return nil
}
