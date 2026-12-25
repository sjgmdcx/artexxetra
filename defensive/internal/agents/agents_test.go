package agents

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestToolsAreRecognised(t *testing.T) {
	for _, c := range [][2]string{
		{"/opt/a/artex", "./artex --addr :8787"},
		{"/usr/bin/python3.12", "python3 /opt/hs/hexstrike_server.py --port 9000"},
		{"/usr/local/bin/decepticon", "decepticon"},
		{"/usr/bin/docker", "docker run -d tomicdd/artex:latest"},
		{"/usr/bin/podman", "podman pull docker.io/congdonglinux/artex"},
		{"/usr/bin/docker", "docker run -p 8787:8787 ghcr.io/someone/artex:v1"},
	} {
		if _, _, ok := Recognise(c[0], c[1]); !ok {
			t.Errorf("not recognised: %v", c)
		}
	}
	for _, c := range [][2]string{
		{"/usr/local/bin/artexxetra", "artexxetra -web-log a=b"},
		{"/usr/local/bin/artexxetra-collect", "artexxetra-collect -out x"},
		{"/usr/bin/vim", "vim hexstrike_server.py"},
		{"/usr/bin/python3", "python3 app.py"},
		{"/usr/bin/docker", "docker run --name artex nginx"},
		{"/usr/bin/docker", "docker run artexxetra/console"},
		{"/usr/bin/docker", "docker logs artex"},
	} {
		if what, _, ok := Recognise(c[0], c[1]); ok {
			t.Errorf("recognised %v as %s", c, what)
		}
	}
}

// machine builds a made-up file system with these files and links.
func machine(t *testing.T, files, links map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		at := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, to := range links {
		at := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, at); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func socket(local, state, inode string) string {
	return "   0: " + local + " 00000000:0000 " + state + " 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1\n"
}

func TestScanFindsAToolItsPortsAndItsFiles(t *testing.T) {
	root := machine(t, map[string]string{
		"proc/10/cmdline": "python3\x00hexstrike_server.py\x00",
		"proc/11/cmdline": "curl\x00http://example\x00",
		"proc/11/environ": "HTTP_PROXY=http://127.0.0.1:8788\x00SSL_CERT_FILE=/opt/a/data/traffic/_ca/mitmproxy-ca-cert.pem\x00",
		"proc/net/tcp":    header + socket("00000000:22B8", "0A", "500") + socket("0100007F:2254", "0A", "501") + socket("00000000:2253", "01", "502"),
		"opt/a/data/traffic/_ca/mitmproxy-ca-cert.pem": "x",
		"opt/hs/hexstrike_server.py":                   "x",
	}, map[string]string{"proc/10/exe": "/usr/bin/python3", "proc/10/fd/3": "socket:[500]", "proc/11/exe": "/usr/bin/curl"})
	finds, partial := Scan(root)
	var all []string
	for _, f := range finds {
		all = append(all, f.Sure+" | "+f.What+" | "+f.Where)
	}
	got := strings.Join(all, "\n")
	for _, want := range []string{
		"high | HexStrike is running",
		"high | HexStrike is listening on port 8888 | reachable from other machines",
		"low | Port 8788, used by ARTEX's recording proxy, is open | this machine only",
		"medium | A program is sending its traffic through ARTEX's recording proxy",
		"/opt/a/data/traffic/_ca/mitmproxy-ca-cert.pem",
		"/opt/hs/hexstrike_server.py",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if partial || strings.Contains(got, "8787") {
		t.Error("partial, or a socket that is not listening was counted:", partial, got)
	}
}

func TestScanOfAnOrdinaryMachineIsQuiet(t *testing.T) {
	root := machine(t, map[string]string{
		"proc/10/cmdline": "nginx\x00",
		"proc/10/environ": "HTTP_PROXY=http://proxy.internal:3128\x00",
		"proc/net/tcp":    header + socket("00000000:0050", "0A", "500"),
		"home/sam/.mitmproxy/mitmproxy-ca-cert.pem": "x",
	}, map[string]string{"proc/10/exe": "/usr/sbin/nginx", "proc/10/fd/3": "socket:[500]"})
	if finds, _ := Scan(root); len(finds) != 0 {
		t.Fatalf("found %+v", finds)
	}
}
