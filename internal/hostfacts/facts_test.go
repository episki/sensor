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
