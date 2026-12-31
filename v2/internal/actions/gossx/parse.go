package gossx

// What the Windows APIs and PowerShell return, read on every OS so that it can
// be tested there.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// tableLayout describes a row of one of the IP Helper tables with owner PIDs
// (MIB_TCPTABLE_OWNER_PID and its kin): a DWORD count, then the rows.
type tableLayout struct{ row, addr, addrLen, port int }

var tableLayouts = map[string]tableLayout{
	"tcp":  {row: 24, addr: 4, addrLen: 4, port: 8},
	"tcp6": {row: 56, addr: 0, addrLen: 16, port: 20},
	"udp":  {row: 12, addr: 0, addrLen: 4, port: 4},
	"udp6": {row: 28, addr: 0, addrLen: 16, port: 20},
}

// parseTable reads a table of listening sockets. Addresses are written as goss
// writes them on Linux.
func parseTable(network string, b []byte) (map[uint16][]string, error) {
	l, ok := tableLayouts[network]
	if !ok || len(b) < 4 {
		return nil, errors.New("the port table is cut short")
	}
	n := binary.LittleEndian.Uint32(b)
	if uint64(n)*uint64(l.row) > uint64(len(b)-4) {
		return nil, errors.New("the port table is cut short")
	}
	out := map[uint16][]string{}
	for i := range int(n) {
		row := b[4+i*l.row:][:l.row]
		// The port is in network order in the low half of its DWORD.
		port := binary.BigEndian.Uint16(row[l.port:])
		ip := net.IP(row[l.addr:][:l.addrLen])
		out[port] = append(out[port], strings.ToUpper(ip.String()))
	}
	return out, nil
}

// parseFeatureList reads "name<TAB>state" lines. A server's states are
// Get-WindowsFeature's InstallState, a client's Win32_OptionalFeature's.
func parseFeatureList(out string, server bool) (map[string]featureState, error) {
	features := map[string]featureState{}
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		name, state, ok := strings.Cut(line, "\t")
		if !ok || name == "" {
			return nil, errors.New("unexpected output")
		}
		var f featureState
		switch {
		case server && state == "Installed", !server && state == "1":
			f.installed = true
		case server && (state == "Available" || state == "Removed"), !server && (state == "2" || state == "3"):
		default:
			f.err = fmt.Errorf("the state of feature %q is %q, neither installed nor not", name, state)
		}
		features[strings.ToLower(name)] = f
	}
	if len(features) == 0 {
		return nil, errors.New("no features were listed")
	}
	return features, nil
}
