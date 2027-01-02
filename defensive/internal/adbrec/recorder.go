// Package adbrec records ADB commands on their way to Android devices. ADB does
// not log what clients ask of a device, so the recorder stands where clients
// connect: clients talk to it as if it were the ADB server, it writes each device
// command as one JSON line in the format the device log reads, and it passes the
// bytes on to the real ADB server unchanged.
//
// Only the first device service on a connection is recorded, because that is
// how the ADB client uses a connection: it binds to a device, sends one service,
// and the server closes the connection when the service ends. Commands the
// recorder cannot attribute to a device are forwarded but not written.
package adbrec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// maxRequest caps a request. ADB services are short, so a larger length is
	// a client that is not speaking ADB.
	maxRequest = 64 << 10
	// maxDevices caps the device list read from the server.
	maxDevices     = 1 << 20
	dialTimeout    = 5 * time.Second
	requestTimeout = 30 * time.Second
	// unknownSerial is written when the device cannot be named, such as two
	// phones on the server with the client asking for any of them.
	unknownSerial = "unknown"
)

var errLength = errors.New("request length is not four hex digits within the limit")

// Recorder listens where ADB clients connect and forwards to the real server.
type Recorder struct {
	// Upstream is the real ADB server, such as 127.0.0.1:5038.
	Upstream string
	// Log receives one JSON line per device command. Writes are serialised.
	Log io.Writer
	// Now gives the time of each command. Nil means time.Now.
	Now func() time.Time

	mu sync.Mutex
}

// entry is one line of the log. Its fields match what devicelog.Parse reads.
type entry struct {
	Time    string `json:"time"`
	Source  string `json:"source"`
	Serial  string `json:"serial"`
	Service string `json:"service"`
}

// Serve accepts clients on ln until ctx ends. Each client gets its own
// goroutine, so a long shell session does not hold up the others.
func (r *Recorder) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		client, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go r.handle(client)
	}
}

// handle runs one client connection. Before a device is bound, it answers host
// commands by forwarding them. After a transport command succeeds, the next
// request is a device service: it is recorded, forwarded, and the connection is
// then copied both ways until one side closes.
func (r *Recorder) handle(client net.Conn) {
	defer client.Close()
	source := sourceOf(client.RemoteAddr())

	var up net.Conn // set once the client is bound to a device
	var serial string
	defer func() {
		if up != nil {
			up.Close()
		}
	}()

	for {
		client.SetReadDeadline(time.Now().Add(requestTimeout))
		service, err := readRequest(client)
		client.SetReadDeadline(time.Time{})
		if err != nil {
			if errors.Is(err, errLength) {
				writeFail(client, err.Error())
			}
			return
		}

		if up != nil {
			r.record(source, serial, service)
			if err := writeRequest(up, service); err != nil {
				return
			}
			pipe(client, up)
			return
		}

		if strings.HasPrefix(service, "host-serial:") {
			// host-serial:<serial>:<command> asks a device one command and closes.
			dev, cmd, _ := strings.Cut(strings.TrimPrefix(service, "host-serial:"), ":")
			r.record(source, dev, cmd)
			r.forwardAndPipe(client, service)
			return
		}
		if !strings.HasPrefix(service, "host:") {
			// A device service without a bound device: the server refuses it.
			r.forwardAndPipe(client, service)
			return
		}
		if refused(service) {
			writeFail(client, "not recorded: port forwarding by transport id is not supported here")
			return
		}
		isTransport, target, needsLookup := transportTarget(service)
		if !isTransport {
			// Any other host command, such as host:version or host:devices.
			r.forwardAndPipe(client, service)
			return
		}

		if needsLookup {
			target = r.onlyDevice()
		}
		conn, err := net.DialTimeout("tcp", r.Upstream, dialTimeout)
		if err != nil {
			writeFail(client, "ADB server is not reachable")
			return
		}
		if err := writeRequest(conn, service); err != nil {
			conn.Close()
			return
		}
		status, err := readN(conn, 4)
		if err != nil {
			conn.Close()
			return
		}
		if _, err := client.Write([]byte(status)); err != nil {
			conn.Close()
			return
		}
		if status != "OKAY" {
			// The server reports the failure and closes. Pass it on as it is.
			io.Copy(client, conn)
			conn.Close()
			return
		}
		up = conn
		serial = target
	}
}

// record writes one device command. The time is the moment the request arrived.
func (r *Recorder) record(source, serial, service string) {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	if serial == "" {
		serial = unknownSerial
	}
	line, err := json.Marshal(entry{
		Time:    now().UTC().Format(time.RFC3339),
		Source:  source,
		Serial:  serial,
		Service: keep(service),
	})
	if err != nil {
		slog.Error("could not encode an ADB command", "error", err)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.Log.Write(append(line, '\n')); err != nil {
		slog.Error("could not write the ADB command log", "error", err)
	}
}

// forwardAndPipe sends one request to the server and copies the rest of the
// connection both ways. Used for host commands and requests that are not bound.
func (r *Recorder) forwardAndPipe(client net.Conn, service string) {
	conn, err := net.DialTimeout("tcp", r.Upstream, dialTimeout)
	if err != nil {
		writeFail(client, "ADB server is not reachable")
		return
	}
	defer conn.Close()
	if err := writeRequest(conn, service); err != nil {
		return
	}
	pipe(client, conn)
}

// onlyDevice names the phone a transport-any request will reach. It asks the
// server for its device list. If exactly one phone is attached, that is the
// target. Otherwise the serial is unknown.
func (r *Recorder) onlyDevice() string {
	conn, err := net.DialTimeout("tcp", r.Upstream, dialTimeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if err := writeRequest(conn, "host:devices"); err != nil {
		return ""
	}
	status, err := readN(conn, 4)
	if err != nil || status != "OKAY" {
		return ""
	}
	body, err := readFrame(conn, maxDevices)
	if err != nil {
		return ""
	}
	var found []string
	for _, line := range strings.Split(body, "\n") {
		serial, state, ok := strings.Cut(line, "\t")
		if ok && state == "device" {
			found = append(found, serial)
		}
	}
	if len(found) == 1 {
		return found[0]
	}
	return ""
}

// transportTarget reads a host command that binds a connection to a device.
// serial is set when the command names one. needsLookup is true for the commands
// that take whichever device is attached.
func transportTarget(service string) (isTransport bool, serial string, needsLookup bool) {
	if s, ok := strings.CutPrefix(service, "host:transport:"); ok {
		return true, s, false
	}
	switch service {
	case "host:transport-any", "host:transport-usb", "host:transport-local":
		return true, "", true
	}
	return false, "", false
}

// refused reports the transport forms the recorder cannot attribute to a serial.
// They are refused rather than passed on, so a client cannot bypass the log.
func refused(service string) bool {
	return strings.HasPrefix(service, "host:tport:") || strings.HasPrefix(service, "host:transport-id:")
}

// keep returns a command as it is written to the log. Text typed with a direct
// `input text` command is cut to the words `input text`, so the log never holds
// what was typed. Everything else is kept as sent.
func keep(service string) string {
	head, body, ok := strings.Cut(service, ":")
	if !ok || !(head == "shell" || head == "exec" || strings.HasPrefix(head, "shell,")) {
		return service
	}
	fields := strings.Fields(body)
	if len(fields) >= 2 && fields[0] == "input" && fields[1] == "text" {
		return head + ":input text"
	}
	return service
}

// sourceOf returns the client's address without its port, or "" when unknown.
func sourceOf(addr net.Addr) string {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return ""
	}
	return ap.Addr().Unmap().String()
}

// readRequest reads one ADB request: four hex digits of length, then the text.
func readRequest(r io.Reader) (string, error) {
	hdr, err := readN(r, 4)
	if err != nil {
		return "", err
	}
	n, err := strconv.ParseUint(hdr, 16, 32)
	if err != nil || n > maxRequest {
		return "", errLength
	}
	body, err := readN(r, int(n))
	if err != nil {
		return "", err
	}
	return body, nil
}

// readFrame reads a length-prefixed reply, such as the device list.
func readFrame(r io.Reader, limit uint64) (string, error) {
	hdr, err := readN(r, 4)
	if err != nil {
		return "", err
	}
	n, err := strconv.ParseUint(hdr, 16, 32)
	if err != nil || n > limit {
		return "", errLength
	}
	return readN(r, int(n))
}

// readN reads exactly n bytes. It must not buffer ahead: whatever follows the
// request belongs to the stream that is copied on.
func readN(r io.Reader, n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func writeRequest(w io.Writer, service string) error {
	_, err := fmt.Fprintf(w, "%04x%s", len(service), service)
	return err
}

// writeFail sends the server's refusal: FAIL, the message length, the message.
func writeFail(w io.Writer, msg string) {
	fmt.Fprintf(w, "FAIL%04x%s", len(msg), msg)
}

// pipe copies both ways until either side closes, then closes both.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
	<-done
}
