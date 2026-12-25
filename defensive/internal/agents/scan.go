package agents

import (
	"bufio"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Find is one sign of an attack tool.
type Find struct {
	What, Sure, Where string
}

// Ports the tools use unless told otherwise.
var ports = map[int]string{8787: "ARTEX's console", 8788: "ARTEX's recording proxy", 8888: "HexStrike's server"}

// Files only the tools leave, looked for below the directories software is kept in.
var (
	searched = []string{"root", "home", "opt", "srv", "usr/local"}
	marks    = map[string]string{"_ca/mitmproxy-ca-cert.pem": "the certificate of ARTEX's recording proxy", "hexstrike_server.py": "HexStrike's server"}
)

const (
	searchDepth = 7
	searchLimit = 200_000 // files and directories
)

// Scan looks over this machine and changes nothing. root is the top of the file
// system, and is only different in tests. partial is true when some processes
// could not be read, as happens without root.
func Scan(root string) (finds []Find, partial bool) {
	proc := filepath.Join(root, "proc")
	entries, err := os.ReadDir(proc)
	if err != nil {
		partial = true
	}
	listening := listeners(filepath.Join(proc, "net"))
	owner := map[string]string{} // socket to the tool that holds it
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(proc, strconv.Itoa(pid))
		program, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil {
			partial = partial || os.IsPermission(err)
			continue
		}
		program = strings.TrimSuffix(program, " (deleted)")
		args, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
		command := strings.ReplaceAll(strings.TrimRight(string(args), "\x00"), "\x00", " ")
		where := "process " + strconv.Itoa(pid) + ", " + program
		what, sure, ok := Recognise(program, command)
		if ok {
			finds = append(finds, Find{what + " is running", sure, where})
		}
		if environment, err := os.ReadFile(filepath.Join(dir, "environ")); err == nil && recorded(string(environment)) {
			finds = append(finds, Find{"A program is sending its traffic through ARTEX's recording proxy", Medium, where})
		}
		fds, _ := os.ReadDir(filepath.Join(dir, "fd"))
		for _, fd := range fds {
			link, _ := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
			if inode, found := strings.CutPrefix(link, "socket:["); found {
				if inode = strings.TrimSuffix(inode, "]"); listening[inode].port != 0 {
					owner[inode] = what
				}
			}
		}
	}
	for inode, l := range listening {
		tool, known := ports[l.port]
		held := owner[inode]
		if !known && held == "" {
			continue
		}
		sure, what := Low, "Port "+strconv.Itoa(l.port)+", used by "+tool+", is open"
		if held != "" {
			sure, what = High, held+" is listening on port "+strconv.Itoa(l.port)
		}
		where := "this machine only"
		if !l.local {
			where = "reachable from other machines"
		}
		finds = append(finds, Find{what, sure, where})
	}
	finds = append(finds, files(root)...)
	order := []string{High, Medium, Low}
	slices.SortFunc(finds, func(a, b Find) int {
		if n := slices.Index(order, a.Sure) - slices.Index(order, b.Sure); n != 0 {
			return n
		}
		return strings.Compare(a.What+a.Where, b.What+b.Where)
	})
	return slices.Compact(finds), partial
}

// recorded reports whether a process was set up as ARTEX sets up its tools.
func recorded(environment string) bool {
	var proxy, ca bool
	for _, v := range strings.Split(environment, "\x00") {
		name, value, _ := strings.Cut(v, "=")
		switch strings.ToUpper(name) {
		case "HTTP_PROXY", "HTTPS_PROXY":
			proxy = proxy || strings.Contains(value, "127.0.0.1") || strings.Contains(value, "localhost")
		case "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS":
			ca = ca || strings.HasSuffix(value, "/_ca/mitmproxy-ca-cert.pem")
		}
	}
	return proxy && ca
}

type listener struct {
	port  int
	local bool // only this machine can reach it
}

// listeners reads the kernel's tables of TCP sockets, by inode.
func listeners(net string) map[string]listener {
	found := map[string]listener{}
	for _, table := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(net, table))
		if err != nil {
			continue
		}
		lines := bufio.NewScanner(f)
		for lines.Scan() {
			fields := strings.Fields(lines.Text())
			if len(fields) < 10 || fields[3] != "0A" { // not listening
				continue
			}
			address, port, _ := strings.Cut(fields[1], ":")
			n, err := strconv.ParseUint(port, 16, 16)
			if err != nil {
				continue
			}
			// Addresses are in the machine's byte order, so 127.0.0.1 ends in 7F.
			local := len(address) == 8 && strings.HasSuffix(address, "7F") ||
				address == "00000000000000000000000001000000" ||
				strings.HasPrefix(address, "0000000000000000FFFF0000") && strings.HasSuffix(address, "7F")
			found[fields[9]] = listener{int(n), local}
		}
		f.Close()
	}
	return found
}

// files looks for what the tools leave behind.
func files(root string) []Find {
	var finds []Find
	seen := 0
	for _, top := range searched {
		base := filepath.Join(root, top)
		filepath.WalkDir(base, func(at string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable: the rest is still worth looking at
			}
			if seen++; seen > searchLimit {
				return filepath.SkipAll
			}
			rel, _ := filepath.Rel(base, at)
			if d.IsDir() && (strings.Count(filepath.ToSlash(rel), "/") >= searchDepth || d.Name() == "node_modules" || d.Name() == ".git") {
				return filepath.SkipDir
			}
			slashed := filepath.ToSlash(at)
			for mark, what := range marks {
				if !d.IsDir() && (d.Name() == mark || strings.HasSuffix(slashed, "/"+mark)) {
					name, _ := filepath.Rel(root, at)
					sure := Medium
					if !strings.Contains(mark, "/") {
						sure = High
					}
					finds = append(finds, Find{"A file holds " + what, sure, path.Join("/", filepath.ToSlash(name))})
				}
			}
			return nil
		})
	}
	return finds
}
