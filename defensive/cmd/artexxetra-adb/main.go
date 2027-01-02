// Command artexxetra-adb records the ADB commands that clients send to Android
// devices. Clients connect to it as if it were the ADB server. It writes each
// device command as a JSON line for -device-log, and passes the traffic on to the
// real ADB server unchanged.
//
// Run the real server on another port, then this recorder on the default one:
//
//	ANDROID_ADB_SERVER_PORT=5038 adb start-server
//	artexxetra-adb -upstream 127.0.0.1:5038 -log /var/log/artexxetra/adb.jsonl
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/sjgmdcx/artexxetra/defensive/internal/adbrec"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("artexxetra-adb", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:5037", "where ADB clients connect. The default is ADB's own port. Anything other than loopback lets other machines reach the phones")
	upstream := flags.String("upstream", "127.0.0.1:5038", "the real ADB server, started on this port with ANDROID_ADB_SERVER_PORT")
	logPath := flags.String("log", "", "JSON lines file to append device commands to. It is created private to this user")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *logPath == "" {
		return errors.New("-log is required, such as -log /var/log/artexxetra/adb.jsonl")
	}

	file, err := os.OpenFile(*logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	log.Printf("recording ADB on %s to %s, passing on to %s", ln.Addr(), *logPath, *upstream)

	recorder := &adbrec.Recorder{Upstream: *upstream, Log: file}
	return recorder.Serve(ctx, ln)
}
