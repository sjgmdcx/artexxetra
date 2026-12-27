// Command artexxetra-identity revokes and disables identities that ARTEXXETRA
// has contained, with the provider tools and credentials of the machine it runs
// on, and reports what it read back. The credentials never leave that machine.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/identity"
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
	flags := flag.NewFlagSet("artexxetra-identity", flag.ContinueOnError)
	server := flags.String("server", "", "where ARTEXXETRA receives from other machines, such as https://artexxetra.internal:8443")
	tokenFile := flags.String("token-file", "", "file holding this machine's sender token")
	ca := flags.String("ca", "", "certificate to trust for the server, when it is not from a public authority")
	every := flags.Duration("every", 10*time.Second, "how often to look, apply and report")
	agent := identity.Agent{Run: identity.Command}
	flags.StringVar(&agent.State, "state", "/var/lib/artexxetra-identity", "directory that remembers what was changed")
	possible := []string{identity.EntraUser, identity.ADUser, identity.AWSKey, identity.AWSRole, identity.K8sToken}
	flags.Func("handle", "kind this machine has the tool and rights for: "+strings.Join(possible, ", ")+". Repeat it for more", func(value string) error {
		if !slices.Contains(possible, value) {
			return fmt.Errorf("is not one of %s", strings.Join(possible, ", "))
		}
		agent.Kinds = append(agent.Kinds, value)
		return nil
	})
	flags.Func("keep", "identity this machine never touches, such as an emergency account. Repeat it for more", func(value string) error {
		agent.Keep = append(agent.Keep, value)
		return nil
	})
	flags.Func("ad-arg", "argument passed to samba-tool, such as -H=ldap://dc1.example. Repeat it for more", func(value string) error {
		agent.ADArgs = append(agent.ADArgs, value)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *every < time.Second || len(agent.Kinds) == 0 {
		return errors.New("usage: artexxetra-identity -server URL -token-file FILE -handle KIND [-ca FILE] [-keep NAME]")
	}
	if err := os.MkdirAll(agent.State, 0o700); err != nil {
		return err
	}
	service, err := intakeclient.New(*server, "/intake/identity", *tokenFile, *ca)
	if err != nil {
		return err
	}
	said, problem := map[int64]string{}, ""
	for {
		err := once(ctx, service, agent, said)
		now := ""
		if err != nil && ctx.Err() == nil {
			now = err.Error()
		}
		if now != "" && now != problem {
			log.Print(now)
		}
		problem = now
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(*every):
		}
	}
}

func once(ctx context.Context, service *intakeclient.Client, agent identity.Agent, said map[int64]string) error {
	var list identity.List
	if err := service.Do(ctx, http.MethodGet, nil, &list); err != nil {
		return fmt.Errorf("could not take the list: %w", err)
	}
	reports := agent.Apply(ctx, list)
	for _, r := range reports {
		if now := r.State + " " + r.Detail; said[r.ID] != now {
			said[r.ID] = now
			log.Printf("containment %d %s. %s", r.ID, r.State, r.Detail)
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
