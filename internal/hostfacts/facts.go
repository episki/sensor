// Package hostfacts turns osquery results (or, without osquery, what the Go
// standard library and a few well-known OS files can tell) into the host facts
// and software list the server expects. It is pure mapping: it never runs a
// query or a process itself.
package hostfacts

import (
	"net"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/episki/sensor/internal/osquery"
	"github.com/episki/sensor/internal/protocol"
)

// Results are the latest rows per scheduled query name.
type Results map[string][]osquery.Row

// Query names (the server's stable keys) this package reads.
const (
	QSystemInfo         = "system_info"
	QOSVersion          = "os_version"
	QInterfaceAddresses = "interface_addresses"
	QInterfaceDetails   = "interface_details"
	QApps               = "apps"
	QPrograms           = "programs"
	QDebPackages        = "deb_packages"
	QRPMPackages        = "rpm_packages"
	QKernelInfo         = "kernel_info"
)

// SoftwareQueries are the queries whose rows become `software`.
var SoftwareQueries = []string{QApps, QPrograms, QDebPackages, QRPMPackages}

// IsSoftwareQuery reports whether name feeds the software list.
func IsSoftwareQuery(name string) bool {
	for _, q := range SoftwareQueries {
		if q == name {
			return true
		}
	}
	return false
}

// Native is what the sensor knows about the host without osquery.
type Native struct {
	Hostname     string
	HardwareUUID string
	OSName       string
	OSVersion    string
	OSBuild      string
	// Patch-level facts (native_*.go): Windows UBR, edition and installation
	// type; the Linux distribution id and running kernel.
	OSRevision         string
	OSEdition          string
	OSInstallationType string
	OSPlatform         string
	KernelVersion      string
	MACs               []string
	IPs                []string
}

// OSFamily maps GOOS to the server's os_family.
func OSFamily(goos string) string {
	switch goos {
	case "darwin":
		return protocol.OSMacOS
	case "windows":
		return protocol.OSWindows
	case "linux":
		return protocol.OSLinux
	default:
		return protocol.OSOther
	}
}

// OsqueryPlatform is this host's name in a scheduled query's `platform`.
func OsqueryPlatform() string { return runtime.GOOS }

// PlatformMatches reports whether a query for `platform` runs here.
func PlatformMatches(platform string) bool {
	switch platform {
	case "", "all":
		return true
	case "posix":
		return runtime.GOOS != "windows"
	default:
		for _, p := range strings.Split(platform, ",") {
			if strings.TrimSpace(p) == runtime.GOOS {
				return true
			}
		}
		return false
	}
}

func first(rows []osquery.Row) osquery.Row {
	if len(rows) == 0 {
		return osquery.Row{}
	}
	return rows[0]
}

// truncate trims s and cuts it to at most max bytes on a rune boundary.
func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func opt(s string, max int) *string {
	s = truncate(s, max)
	if s == "" {
		return nil
	}
	return &s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// Facts builds the host facts from osquery results, filling gaps natively.
// storedUUID is the identity from enrollment, the last resort.
func Facts(res Results, nat Native, storedUUID string) protocol.HostFacts {
	si := first(res[QSystemInfo])
	ov := first(res[QOSVersion])
	family := OSFamily(runtime.GOOS)

	h := protocol.HostFacts{
		Hostname:     truncate(firstNonEmpty(si["hostname"], si["computer_name"], nat.Hostname, "unknown"), protocol.MaxHostname),
		HardwareUUID: truncate(firstNonEmpty(si["uuid"], nat.HardwareUUID, storedUUID), protocol.MaxHardwareUUID),
		OSFamily:     &family,
		OSName:       opt(firstNonEmpty(ov["name"], nat.OSName), protocol.MaxOSField),
		OSVersion:    opt(firstNonEmpty(ov["version"], nat.OSVersion), protocol.MaxOSField),
		OSBuild:      opt(firstNonEmpty(ov["build"], nat.OSBuild), protocol.MaxOSField),
		// osquery's os_version.revision is Windows' UBR (registry, like the
		// native read). Edition and installation type are only native.
		OSRevision:         opt(firstNonEmpty(ov["revision"], nat.OSRevision), protocol.MaxOSField),
		OSEdition:          opt(nat.OSEdition, protocol.MaxOSField),
		OSInstallationType: opt(nat.OSInstallationType, protocol.MaxOSField),
		KernelVersion:      opt(firstNonEmpty(first(res[QKernelInfo])["version"], nat.KernelVersion), protocol.MaxOSField),
	}
	if family == protocol.OSLinux {
		h.OSPlatform = opt(firstNonEmpty(ov["platform"], nat.OSPlatform), protocol.MaxOSField)
	}
	if serial := si["hardware_serial"]; serial != "" && !placeholderSerial(serial) {
		h.SerialNumber = opt(serial, protocol.MaxSerial)
	}
	h.HardwareVendor = opt(si["hardware_vendor"], protocol.MaxHardwareField)
	h.HardwareModel = opt(si["hardware_model"], protocol.MaxHardwareField)
	h.HardwareType = hardwareType(runtime.GOOS, si["hardware_vendor"], si["hardware_model"])

	var macs, ips []string
	for _, r := range res[QInterfaceDetails] {
		macs = append(macs, r["mac"])
	}
	for _, r := range res[QInterfaceAddresses] {
		ips = append(ips, r["address"])
	}
	if len(macs) == 0 {
		macs = nat.MACs
	}
	if len(ips) == 0 {
		ips = nat.IPs
	}
	h.MACAddresses = CleanMACs(macs)
	h.IPAddresses = CleanIPs(ips)
	return h
}

func placeholderSerial(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "none", "default string", "to be filled by o.e.m.", "system serial number", "not specified", "0123456789":
		return true
	}
	return false
}

func hardwareType(goos, vendor, model string) *string {
	set := func(s string) *string { return &s }
	m := strings.ToLower(model)
	v := strings.ToLower(vendor)
	switch goos {
	case "darwin":
		switch {
		case strings.Contains(m, "macbook"):
			return set("laptop")
		case strings.Contains(m, "imac"), strings.Contains(m, "macmini"), strings.Contains(m, "mac mini"),
			strings.Contains(m, "macpro"), strings.Contains(m, "mac pro"), strings.Contains(m, "mac studio"):
			return set("desktop")
		}
	case "linux":
		for _, cloud := range []string{"amazon", "google", "qemu", "kvm", "xen", "vmware", "digitalocean", "openstack", "hetzner", "microsoft corporation"} {
			if strings.Contains(v, cloud) || strings.Contains(m, cloud) {
				return set("compute_instance")
			}
		}
		return set("server")
	}
	return nil
}

var macRE = regexp.MustCompile(`^(?:[0-9a-f]{2}([:-])(?:[0-9a-f]{2}[:-]){4}[0-9a-f]{2})$`)

// CleanMACs lowercases, validates, de-duplicates and drops all-zero /
// broadcast addresses, capped at the server's limit.
func CleanMACs(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range in {
		m = strings.ToLower(strings.TrimSpace(m))
		if !macRE.MatchString(m) {
			continue
		}
		n := strings.NewReplacer(":", "", "-", "").Replace(m)
		if n == "000000000000" || n == "ffffffffffff" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, m)
	}
	sort.Strings(out)
	if len(out) > protocol.MaxMACs {
		out = out[:protocol.MaxMACs]
	}
	return out
}

// CleanIPs validates, strips zone ids, drops loopback / link-local /
// unspecified addresses and de-duplicates, capped at the server's limit.
func CleanIPs(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if i := strings.IndexByte(s, '%'); i >= 0 {
			s = s[:i]
		}
		ip := net.ParseIP(s)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		c := ip.String()
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	if len(out) > protocol.MaxIPs {
		out = out[:protocol.MaxIPs]
	}
	return out
}

var emailRE = regexp.MustCompile(`\s*<[^>]*>`)

// Software maps the software queries' rows to the server's list. It returns
// the list and whether it was truncated to the server's cap.
func Software(res Results) ([]protocol.SoftwareItem, bool) {
	out := []protocol.SoftwareItem{}
	// add appends an item and returns it (nil when the row has no name).
	add := func(name, ver, pub string, installed *string) *protocol.SoftwareItem {
		n := truncate(name, protocol.MaxSoftwareName)
		if n == "" {
			return nil
		}
		out = append(out, protocol.SoftwareItem{
			Name:        n,
			Version:     opt(ver, protocol.MaxSoftwareVer),
			Publisher:   opt(pub, protocol.MaxPublisher),
			InstalledAt: installed,
		})
		return &out[len(out)-1]
	}
	for _, r := range res[QApps] {
		add(firstNonEmpty(r["name"], r["display_name"], r["bundle_name"]), firstNonEmpty(r["bundle_short_version"], r["bundle_version"]), "", nil)
	}
	for _, r := range res[QPrograms] {
		add(r["name"], r["version"], r["publisher"], yyyymmdd(r["install_date"]))
	}
	for _, r := range res[QDebPackages] {
		if st := r["status"]; st != "" && !strings.Contains(st, " installed") {
			continue
		}
		last := add(r["name"], r["version"], emailRE.ReplaceAllString(r["maintainer"], ""), nil)
		src, srcVer := debSource(r["source"])
		if last != nil {
			if src != "" && src != r["name"] {
				last.Source = opt(src, protocol.MaxSoftwareName)
			}
			if srcVer != "" && srcVer != r["version"] {
				last.SourceVersion = opt(srcVer, protocol.MaxSoftwareVer)
			}
			last.Arch = opt(r["arch"], protocol.MaxOSField)
		}
	}
	for _, r := range res[QRPMPackages] {
		ver := r["version"]
		if rel := r["release"]; rel != "" && ver != "" {
			ver += "-" + rel
		}
		last := add(r["name"], ver, r["vendor"], epoch(r["install_time"]))
		if last != nil {
			if src := rpmSourceName(r["source"]); src != "" && src != r["name"] {
				last.Source = opt(src, protocol.MaxSoftwareName)
			}
			if e := strings.TrimSpace(r["epoch"]); e != "" && e != "0" && e != "(none)" {
				last.Epoch = opt(e, protocol.MaxOSField)
			}
			last.Arch = opt(r["arch"], protocol.MaxOSField)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	truncated := false
	if len(out) > protocol.MaxSoftware {
		out, truncated = out[:protocol.MaxSoftware], true
	}
	return out, truncated
}

func yyyymmdd(s string) *string {
	s = strings.TrimSpace(s)
	if len(s) != 8 {
		return nil
	}
	t, err := time.Parse("20060102", s)
	if err != nil {
		return nil
	}
	v := t.UTC().Format(time.RFC3339)
	return &v
}

func epoch(s string) *string {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	v := time.Unix(n, 0).UTC().Format(time.RFC3339)
	return &v
}

// debSource splits dpkg's Source field: empty when the source package has
// the binary's name, "src" when only the name differs, "src (version)" when
// the version differs too (a binNMU).
func debSource(s string) (name, version string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	name, rest, ok := strings.Cut(s, " (")
	if ok {
		version = strings.TrimSuffix(strings.TrimSpace(rest), ")")
	}
	return strings.TrimSpace(name), version
}

// rpmSourceName takes the source package's name from rpm's SOURCERPM
// ("openssl-3.0.7-24.el9.src.rpm" → "openssl"): drop ".src.rpm" (or
// ".nosrc.rpm"), then the last two dash-separated fields (version, release).
func rpmSourceName(srpm string) string {
	s := strings.TrimSpace(srpm)
	switch {
	case strings.HasSuffix(s, ".src.rpm"):
		s = strings.TrimSuffix(s, ".src.rpm")
	case strings.HasSuffix(s, ".nosrc.rpm"):
		s = strings.TrimSuffix(s, ".nosrc.rpm")
	default:
		return ""
	}
	for i := 0; i < 2; i++ {
		j := strings.LastIndexByte(s, '-')
		if j <= 0 {
			return ""
		}
		s = s[:j]
	}
	return s
}
