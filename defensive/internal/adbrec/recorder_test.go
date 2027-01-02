package adbrec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sjgmdcx/artexxetra/defensive/internal/devicelog"
	"github.com/sjgmdcx/artexxetra/defensive/internal/event"
)

// All of this is made up: a fake ADB server and invented serials and commands.
// Nothing here has been run against a real phone or the real ADB server.

// syncBuffer lets the recorder write while the test reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// fakeADB answers the way the ADB server does for the requests these tests send.
type fakeADB struct {
	devices string // body of host:devices, as "serial\tstate" lines
	ln      net.Listener
}

func startFake(t *testing.T, devices string) *fakeADB {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeADB{devices: devices, ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeADB) addr() string { return f.ln.Addr().String() }

func (f *fakeADB) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		req, err := readRequest(c)
		if err != nil {
			return
		}
		switch {
		case req == "host:devices":
			fmt.Fprintf(c, "OKAY%04x%s", len(f.devices), f.devices)
			return
		case strings.HasSuffix(req, "nope"):
			fmt.Fprintf(c, "FAIL%04x%s", len("device not found"), "device not found")
			return
		case strings.HasPrefix(req, "host:transport"):
			c.Write([]byte("OKAY"))
			continue // bound to a device: the next request is a device service
		case strings.HasPrefix(req, "host:"):
			c.Write([]byte("OKAY"))
			return
		default:
			// A device service. Answer with made-up output and close.
			io.WriteString(c, "made-up output for "+req)
			return
		}
	}
}

// recorderFor starts a recorder in front of f and returns its address and log.
func recorderFor(t *testing.T, f *fakeADB) (string, *syncBuffer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := &syncBuffer{}
	r := &Recorder{
		Upstream: f.addr(),
		Log:      log,
		Now:      func() time.Time { return time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC) },
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go r.Serve(ctx, ln)
	return ln.Addr().String(), log
}

func send(t *testing.T, c net.Conn, service string) {
	t.Helper()
	if err := writeRequest(c, service); err != nil {
		t.Fatal(err)
	}
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

// runDevice sends transport then one device service, and returns the reply.
func runDevice(t *testing.T, addr, transport, service string) string {
	t.Helper()
	c := dial(t, addr)
	send(t, c, transport)
	status, err := readN(c, 4)
	if err != nil || status != "OKAY" {
		t.Fatalf("%s: status %q, err %v", transport, status, err)
	}
	send(t, c, service)
	reply, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(reply)
}

func logLines(log *syncBuffer) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func TestShellThroughAnyDeviceIsRecorded(t *testing.T) {
	f := startFake(t, "emulator-5554\tdevice\n")
	addr, log := recorderFor(t, f)

	reply := runDevice(t, addr, "host:transport-any", "shell:input tap 540 1200")
	if reply != "made-up output for shell:input tap 540 1200" {
		t.Fatalf("reply was not passed on unchanged: %q", reply)
	}
	lines := logLines(log)
	if len(lines) != 1 {
		t.Fatalf("want one line, got %d: %q", len(lines), lines)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatal(err)
	}
	if got["serial"] != "emulator-5554" || got["source"] != "127.0.0.1" || got["time"] != "2026-12-25T10:00:00Z" {
		t.Errorf("unexpected fields: %v", got)
	}

	// The line must read back through the device log parser.
	e, err := devicelog.Parse(lines[0])
	if err != nil {
		t.Fatalf("devicelog rejected the recorder's line: %v", err)
	}
	if e.Kind != event.KindDevice || e.Device.Action != devicelog.Input || e.Device.Serial != "emulator-5554" {
		t.Errorf("parsed as %+v", e.Device)
	}
}

func TestTypedTextIsNotWritten(t *testing.T) {
	f := startFake(t, "emulator-5554\tdevice\n")
	addr, log := recorderFor(t, f)

	runDevice(t, addr, "host:transport-any", "shell:input text hunter2-made-up")
	out := log.String()
	if strings.Contains(out, "hunter2-made-up") {
		t.Fatalf("typed text reached the log: %s", out)
	}
	if !strings.Contains(out, `"service":"shell:input text"`) {
		t.Errorf("kind of input not kept: %s", out)
	}
}

func TestExplicitSerialIsUsed(t *testing.T) {
	f := startFake(t, "")
	addr, log := recorderFor(t, f)

	runDevice(t, addr, "host:transport:192.0.2.20:5555", "shell:getprop ro.product.model")
	lines := logLines(log)
	if len(lines) != 1 || !strings.Contains(lines[0], `"serial":"192.0.2.20:5555"`) {
		t.Fatalf("serial not recorded: %q", lines)
	}
	e, err := devicelog.Parse(lines[0])
	if err != nil {
		t.Fatal(err)
	}
	if e.Device.Action != devicelog.Shell {
		t.Errorf("getprop sorted as %s", e.Device.Action)
	}
}

func TestSeveralDevicesGiveUnknownSerial(t *testing.T) {
	f := startFake(t, "emulator-5554\tdevice\nemulator-5556\tdevice\n")
	addr, log := recorderFor(t, f)

	runDevice(t, addr, "host:transport-any", "shell:screencap -p")
	lines := logLines(log)
	if len(lines) != 1 || !strings.Contains(lines[0], `"serial":"unknown"`) {
		t.Fatalf("want unknown serial, got %q", lines)
	}
}

func TestOfflineDeviceIsIgnored(t *testing.T) {
	f := startFake(t, "emulator-5554\toffline\nR58MADEUP01\tdevice\n")
	addr, log := recorderFor(t, f)

	runDevice(t, addr, "host:transport-any", "shell:id")
	if !strings.Contains(log.String(), `"serial":"R58MADEUP01"`) {
		t.Fatalf("the one attached device was not named: %s", log.String())
	}
}

func TestHostCommandsAreNotRecorded(t *testing.T) {
	f := startFake(t, "")
	addr, log := recorderFor(t, f)

	c := dial(t, addr)
	send(t, c, "host:version")
	io.ReadAll(c)
	if logLines(log) != nil {
		t.Fatalf("host command was recorded: %s", log.String())
	}
}

func TestTransportIDIsRefusedNotBypassed(t *testing.T) {
	f := startFake(t, "")
	addr, log := recorderFor(t, f)

	c := dial(t, addr)
	send(t, c, "host:tport:serial:emulator-5554")
	reply, _ := io.ReadAll(c)
	if !strings.HasPrefix(string(reply), "FAIL") {
		t.Fatalf("want FAIL, got %q", reply)
	}
	if logLines(log) != nil {
		t.Fatalf("refused command was recorded: %s", log.String())
	}
}

func TestFailedTransportIsPassedOn(t *testing.T) {
	f := startFake(t, "")
	addr, log := recorderFor(t, f)

	c := dial(t, addr)
	send(t, c, "host:transport:nope")
	reply, _ := io.ReadAll(c)
	if !strings.HasPrefix(string(reply), "FAIL0010device not found") {
		t.Fatalf("failure not passed on: %q", reply)
	}
	if logLines(log) != nil {
		t.Fatalf("failed transport was recorded: %s", log.String())
	}
}

func TestBadLengthIsRefused(t *testing.T) {
	f := startFake(t, "")
	addr, _ := recorderFor(t, f)

	c := dial(t, addr)
	io.WriteString(c, "zzzzhello")
	reply, _ := io.ReadAll(c)
	if !strings.HasPrefix(string(reply), "FAIL") {
		t.Fatalf("want FAIL for a bad length, got %q", reply)
	}
}

func TestHostSerialIsRecorded(t *testing.T) {
	f := startFake(t, "")
	addr, log := recorderFor(t, f)

	c := dial(t, addr)
	send(t, c, "host-serial:emulator-5554:get-state")
	io.ReadAll(c)
	lines := logLines(log)
	if len(lines) != 1 || !strings.Contains(lines[0], `"serial":"emulator-5554"`) || !strings.Contains(lines[0], `"service":"get-state"`) {
		t.Fatalf("host-serial not recorded as expected: %q", lines)
	}
}

func TestEachDeviceCommandGetsItsOwnLine(t *testing.T) {
	f := startFake(t, "emulator-5554\tdevice\n")
	addr, log := recorderFor(t, f)

	for _, service := range []string{"shell:input keyevent 3", "shell:screencap -p", "root:"} {
		runDevice(t, addr, "host:transport-any", service)
	}
	lines := logLines(log)
	if len(lines) != 3 {
		t.Fatalf("want three lines, got %d", len(lines))
	}
	for _, l := range lines {
		if _, err := devicelog.Parse(l); err != nil {
			t.Errorf("%s: %v", l, err)
		}
	}
}

func TestKeepCutsOnlyDirectInputText(t *testing.T) {
	for in, want := range map[string]string{
		"shell:input text secret":          "shell:input text",
		"shell,v2,TERM=xterm:input text x": "shell,v2,TERM=xterm:input text",
		"shell:input tap 1 2":              "shell:input tap 1 2",
		"shell:pm list packages":           "shell:pm list packages",
		"tcp:5555":                         "tcp:5555",
	} {
		if got := keep(in); got != want {
			t.Errorf("keep(%q) = %q, want %q", in, got, want)
		}
	}
}
