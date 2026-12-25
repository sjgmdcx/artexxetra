package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"strings"
)

// makeDecoy prints a made-up settings file to leave where an attacker would
// look. Its account does not exist and nothing stores its password, so it opens
// nothing. Each call gives new values.
func makeDecoy() error {
	account := "svc-" + strings.ToLower(rand.Text()[:6])
	fmt.Printf("APP_ENV=production\nADMIN_USER=%s\nADMIN_PASSWORD=%s\n", account, rand.Text()[:20])
	fmt.Fprintf(os.Stderr, "Save this where your web server will serve it, such as /backup/settings.old.\n"+
		"Then, under Rules, add that path to \"Decoy file requested\" and %s to \"Decoy password used\".\n", account)
	return nil
}
