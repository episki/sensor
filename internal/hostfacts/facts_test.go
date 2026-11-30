package hostfacts

import (
	"runtime"
	"strings"
	"testing"

	"github.com/episki/sensor/internal/osquery"
	"github.com/episki/sensor/internal/protocol"
)

func TestFactsPreferOsqueryAndFillFromNative(t *testing.T) {
	res := Results{
		QSystemInfo: {{"hostname": "mac-1", "uuid": "UUID-1", "hardware_serial": "C02X", "hardware_vendor": "Apple Inc.", "hardware_model": "MacBookPro18,1"}},
		QOSVersion:  {{"name": "macOS", "version": "15.1", "build": "24B83"}},
		QInterfaceAddresses: {
			{"address": "127.0.0.1"}, {"address": "fe80::1%en0"}, {"address": "10.0.0.5"}, {"address": "10.0.0.5"}, {"address": "2001:db8::1"}, {"address": "junk"},
		},
		QInterfaceDetails: {{"mac": "AA:BB:CC:DD:EE:FF"}, {"mac": "00:00:00:00:00:00"}, {"mac": ""}, {"mac": "aa:bb:cc:dd:ee:ff"}},
	}
	h := Facts(res, Native{Hostname: "native", HardwareUUID: "N-UUID", OSName: "x"}, "stored")
	if h.Hostname != "mac-1" || h.HardwareUUID != "UUID-1" || *h.OSName != "macOS" || *h.SerialNumber != "C02X" {
		t.Fatalf("facts = %+v", h)
	}
	if strings.Join(h.IPAddresses, ",") != "10.0.0.5,2001:db8::1" {
		t.Fatalf("ips = %v", h.IPAddresses)
	}
	if strings.Join(h.MACAddresses, ",") != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("macs = %v", h.MACAddresses)
	}
	if *h.OSFamily != OSFamily(runtime.GOOS) {
		t.Fatal("os family wrong")
	}
}

func TestFactsWithoutOsquery(t *testing.T) {
	h := Facts(Results{}, Native{Hostname: "box", OSName: "Ubuntu", MACs: []string{"02:42:ac:11:00:02"}, IPs: []string{"172.17.0.2"}}, "stored-uuid")
	if h.Hostname != "box" || h.HardwareUUID != "stored-uuid" || *h.OSName != "Ubuntu" {
		t.Fatalf("facts = %+v", h)
	}
	if len(h.MACAddresses) != 1 || len(h.IPAddresses) != 1 {
		t.Fatalf("native interfaces not used: %+v", h)
	}
	if h.SerialNumber != nil || h.HardwareModel != nil {
		t.Fatal("unknown fields must be omitted, not empty")
	}
}

func TestFactsTruncateToServerBounds(t *testing.T) {
	long := strings.Repeat("é", 300) // 600 bytes
	h := Facts(Results{QSystemInfo: {{"hostname": long, "uuid": long, "hardware_model": long}}}, Native{}, "")
	if len(h.Hostname) > protocol.MaxHostname || len(h.HardwareUUID) > protocol.MaxHardwareUUID || len(*h.HardwareModel) > protocol.MaxHardwareField {
		t.Fatal("not truncated")
	}
	if !strings.HasPrefix(h.Hostname, "é") || strings.ContainsRune(h.Hostname, '�') {
		t.Fatal("truncation broke a rune")
	}
}

func TestSoftwareMapping(t *testing.T) {
	res := Results{
		QApps:     {{"name": "Safari.app", "bundle_short_version": "18.1"}, {"name": ""}},
		QPrograms: {{"name": "7-Zip", "version": "23.01", "publisher": "Igor Pavlov", "install_date": "20240115"}},
		QDebPackages: {
			{"name": "curl", "version": "8.5.0", "maintainer": "Ubuntu Developers <ubuntu-devel@example.org>", "status": "install ok installed"},
			{"name": "gone", "version": "1", "status": "deinstall ok config-files"},
		},
		QRPMPackages: {{"name": "bash", "version": "5.2", "release": "1.el9", "vendor": "Red Hat", "install_time": "1700000000"}},
	}
	sw, truncated := Software(res)
	if truncated || len(sw) != 4 {
		t.Fatalf("software = %+v", sw)
	}
	byName := map[string]protocol.SoftwareItem{}
	for _, s := range sw {
		byName[s.Name] = s
	}
	if *byName["curl"].Publisher != "Ubuntu Developers" {
		t.Errorf("email not stripped: %q", *byName["curl"].Publisher)
	}
	if *byName["bash"].Version != "5.2-1.el9" || *byName["bash"].InstalledAt != "2023-11-14T22:13:20Z" {
		t.Errorf("rpm = %+v", byName["bash"])
	}
	if *byName["7-Zip"].InstalledAt != "2024-01-15T00:00:00Z" {
		t.Errorf("programs date = %v", *byName["7-Zip"].InstalledAt)
	}
	if byName["Safari.app"].Publisher != nil {
		t.Error("empty publisher must be omitted")
	}
}

func TestSoftwareCap(t *testing.T) {
	rows := make([]osquery.Row, protocol.MaxSoftware+5)
	for i := range rows {
		rows[i] = osquery.Row{"name": "pkg" + strings.Repeat("x", i%7), "version": "1"}
	}
	sw, truncated := Software(Results{QDebPackages: rows})
	if !truncated || len(sw) != protocol.MaxSoftware {
		t.Fatalf("cap not applied: %d %v", len(sw), truncated)
	}
}

func TestPlatformMatches(t *testing.T) {
	if !PlatformMatches("all") || !PlatformMatches(runtime.GOOS) || PlatformMatches("plan9") {
		t.Fatal("platform matching wrong")
	}
}

func TestCollectNativeDoesNotPanic(t *testing.T) {
	n := CollectNative()
	if n.Hostname == "" {
		t.Fatal("no hostname")
	}
}

// Linux packages carry what advisory matching needs: the source package (when
// it differs), its version (a binNMU), an RPM epoch and the arch.
func TestSoftwarePackageSourceFields(t *testing.T) {
	res := Results{
		QDebPackages: {
			{"name": "libssl3t64", "version": "3.0.13-0ubuntu3.4", "source": "openssl", "arch": "amd64", "status": "install ok installed"},
			{"name": "openssl", "version": "3.0.13-0ubuntu3.4", "source": "", "arch": "amd64", "status": "install ok installed"},
			{"name": "libfoo1", "version": "1.2-3+b1", "source": "foo (1.2-3)", "arch": "arm64", "status": "install ok installed"},
			{"name": "", "version": "1", "source": "ghost"},
			{"name": "removed", "version": "1", "status": "deinstall ok config-files"},
		},
		QRPMPackages: {
			{"name": "openssl-libs", "version": "3.0.7", "release": "24.el9", "epoch": "1", "arch": "x86_64", "source": "openssl-3.0.7-24.el9.src.rpm"},
			{"name": "bash", "version": "5.1.8", "release": "9.el9", "epoch": "", "arch": "x86_64", "source": "bash-5.1.8-9.el9.src.rpm"},
			{"name": "gpg-pubkey", "version": "fd431d51", "release": "4ae0493b", "epoch": "(none)", "arch": "(none)", "source": ""},
		},
	}
	sw, _ := Software(res)
	got := map[string]protocol.SoftwareItem{}
	for _, s := range sw {
		got[s.Name] = s
	}
	str := func(p *string) string {
		if p == nil {
			return "<nil>"
		}
		return *p
	}
	cases := []struct{ name, source, srcVer, epoch, arch string }{
		{"libssl3t64", "openssl", "<nil>", "<nil>", "amd64"},
		{"openssl", "<nil>", "<nil>", "<nil>", "amd64"},
		{"libfoo1", "foo", "1.2-3", "<nil>", "arm64"},
		{"openssl-libs", "openssl", "<nil>", "1", "x86_64"},
		{"bash", "<nil>", "<nil>", "<nil>", "x86_64"},
		{"gpg-pubkey", "<nil>", "<nil>", "<nil>", "(none)"},
	}
	for _, c := range cases {
		s, ok := got[c.name]
		if !ok {
			t.Errorf("%s missing", c.name)
			continue
		}
		if str(s.Source) != c.source || str(s.SourceVersion) != c.srcVer || str(s.Epoch) != c.epoch || str(s.Arch) != c.arch {
			t.Errorf("%s: source=%s source_version=%s epoch=%s arch=%s", c.name, str(s.Source), str(s.SourceVersion), str(s.Epoch), str(s.Arch))
		}
	}
	if _, ok := got["removed"]; ok {
		t.Error("a removed package was listed")
	}
	if len(sw) != 6 {
		t.Errorf("%d items", len(sw))
	}
}

func TestRPMSourceName(t *testing.T) {
	for in, want := range map[string]string{
		"openssl-3.0.7-24.el9.src.rpm":         "openssl",
		"python3.11-3.11.7-1.el9.src.rpm":      "python3.11",
		"kernel-5.14.0-427.13.1.el9_4.src.rpm": "kernel",
		"foo-bar-baz-1.0-1.nosrc.rpm":          "foo-bar-baz",
		"":                                     "",
		"not-an-srpm":                          "",
		"x.src.rpm":                            "",
	} {
		if got := rpmSourceName(in); got != want {
			t.Errorf("rpmSourceName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Windows' UBR comes from os_version.revision (or the registry natively);
// the kernel and distribution id from kernel_info / os_version on Linux.
func TestPatchLevelFacts(t *testing.T) {
	res := Results{
		QOSVersion:  {{"name": "Microsoft Windows 11 Pro", "version": "10.0.26100", "build": "26100", "revision": "9974", "platform": "windows"}},
		QKernelInfo: {{"version": "6.8.0-45-generic"}},
	}
	nat := Native{OSRevision: "1", OSEdition: "Professional", OSInstallationType: "Client", KernelVersion: "native", OSPlatform: "native"}
	h := Facts(res, nat, "")
	if h.OSRevision == nil || *h.OSRevision != "9974" {
		t.Errorf("revision = %v", h.OSRevision)
	}
	if h.OSEdition == nil || *h.OSEdition != "Professional" || h.OSInstallationType == nil || *h.OSInstallationType != "Client" {
		t.Errorf("edition=%v type=%v", h.OSEdition, h.OSInstallationType)
	}
	if h.KernelVersion == nil || *h.KernelVersion != "6.8.0-45-generic" {
		t.Errorf("kernel = %v", h.KernelVersion)
	}
	// Without osquery the native values are used.
	h = Facts(Results{}, nat, "")
	if h.OSRevision == nil || *h.OSRevision != "1" || h.KernelVersion == nil || *h.KernelVersion != "native" {
		t.Errorf("native fallback: revision=%v kernel=%v", h.OSRevision, h.KernelVersion)
	}
}
