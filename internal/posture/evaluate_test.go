package posture

import (
	"strings"
	"testing"
	"time"

	"github.com/episki/sensor/internal/osquery"
)

var now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func ran(rows ...osquery.Row) Query {
	if rows == nil {
		rows = []osquery.Row{}
	}
	return Query{Rows: rows, Ran: true, At: now.Add(-time.Minute)}
}

func byID(results []Result) map[string]Result {
	out := map[string]Result{}
	for _, r := range results {
		out[r.CheckID] = r
	}
	return out
}

func one(t *testing.T, platform, check string, in Inputs) Result {
	t.Helper()
	r, ok := byID(Evaluate(platform, in, now))[check]
	if !ok {
		t.Fatalf("no result for %s", check)
	}
	return r
}

func TestEvaluateReportsEverySensorCheckAndNeverTheServerOnes(t *testing.T) {
	got := byID(Evaluate(Linux, Inputs{}, now))
	if _, ok := got["os_supported"]; ok {
		t.Fatal("os_supported is the server's")
	}
	if len(got) != len(SensorChecks()) {
		t.Fatalf("got %d results, want %d", len(got), len(SensorChecks()))
	}
	if got["screen_lock"].Status != NA || got["os_updates"].Status != NA {
		t.Fatalf("unsupported checks on linux must be na: %+v", got)
	}
	if got["disk_encryption"].Status != Error {
		t.Fatalf("a check whose queries never ran is an error, got %s", got["disk_encryption"].Status)
	}
}

func TestMissingFailedOrRefusedQueryIsAnErrorNotAVerdict(t *testing.T) {
	cases := map[string]Query{
		"failed":  {Err: "osqueryi timed out"},
		"refused": {Err: "refused by the local guard"},
		"not run": {},
	}
	for name, q := range cases {
		r := one(t, Darwin, "disk_encryption", Inputs{"disk_encryption": q})
		if r.Status != Error || r.Observed != nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
	r := one(t, Darwin, "disk_encryption", Inputs{})
	if r.Status != Error || !strings.Contains(r.Details, "not in this sensor's schedule") {
		t.Fatalf("absent query: %+v", r)
	}
}

func TestDiskEncryption(t *testing.T) {
	on := one(t, Darwin, "disk_encryption", Inputs{"disk_encryption": ran(osquery.Row{"name": "/dev/disk3s1", "filevault_status": "on"})})
	off := one(t, Darwin, "disk_encryption", Inputs{"disk_encryption": ran(osquery.Row{"name": "/dev/disk3s1", "filevault_status": "off", "encrypted": "1"})})
	if on.Status != Pass || off.Status != Fail {
		t.Fatalf("filevault: on=%s off=%s", on.Status, off.Status)
	}
	if !on.ObservedAt.Equal(now.Add(-time.Minute)) {
		t.Fatalf("observed_at is when the rows were collected, got %v", on.ObservedAt)
	}

	bl := func(rows ...osquery.Row) Result {
		return one(t, Windows, "disk_encryption", Inputs{"bitlocker_info": ran(rows...)})
	}
	if r := bl(osquery.Row{"drive_letter": "C:", "protection_status": "1"}); r.Status != Pass {
		t.Fatalf("bitlocker on: %+v", r)
	}
	if r := bl(osquery.Row{"drive_letter": "C:", "protection_status": "0"}); r.Status != Fail {
		t.Fatalf("bitlocker off: %+v", r)
	}
	if r := bl(osquery.Row{"drive_letter": "D:", "protection_status": "1"}); r.Status != Fail {
		t.Fatalf("only a data drive: %+v", r)
	}
	if r := bl(); r.Status != Fail {
		t.Fatalf("no volumes: %+v", r)
	}

	luks := func(mounts, devs []osquery.Row) Result {
		return one(t, Linux, "disk_encryption", Inputs{"mounts_linux": ran(mounts...), "disk_encryption_linux": ran(devs...)})
	}
	root := []osquery.Row{{"path": "/", "device": "/dev/mapper/root", "device_alias": "/dev/dm-0"}}
	if r := luks(root, []osquery.Row{{"name": "/dev/dm-0", "encrypted": "1", "type": "crypt"}}); r.Status != Pass {
		t.Fatalf("luks root: %+v", r)
	}
	lvm := []osquery.Row{{"path": "/", "device": "/dev/mapper/vg-root", "device_alias": "/dev/dm-1"}}
	if r := luks(lvm, []osquery.Row{{"name": "/dev/dm-1", "encrypted": "0"}, {"name": "/dev/dm-0", "encrypted": "1", "type": "crypt"}}); r.Status != Pass {
		t.Fatalf("lvm on luks: %+v", r)
	}
	plain := []osquery.Row{{"path": "/", "device": "/dev/sda2", "device_alias": "/dev/sda2"}}
	if r := luks(plain, []osquery.Row{{"name": "/dev/sda2", "encrypted": "0"}}); r.Status != Fail {
		t.Fatalf("plain root: %+v", r)
	}
	if r := luks(nil, nil); r.Status != Error {
		t.Fatalf("no root mount: %+v", r)
	}
}

func TestScreenLockReportsTheTimeoutOrAnError(t *testing.T) {
	mp := func(rows ...osquery.Row) Inputs {
		return Inputs{"managed_policies": ran(rows...), "screenlock": ran()}
	}
	ss := func(name, value string) osquery.Row {
		return osquery.Row{"domain": "com.apple.screensaver", "name": name, "value": value}
	}
	r := one(t, Darwin, "screen_lock", mp(ss("askForPassword", "1"), ss("askForPasswordDelay", "5"), ss("idleTime", "600")))
	if r.Status != Pass || r.Observed["timeout_seconds"] != 605 {
		t.Fatalf("managed: %+v", r)
	}
	if r := one(t, Darwin, "screen_lock", mp(ss("askForPassword", "0"), ss("idleTime", "600"))); r.Status != Fail {
		t.Fatalf("managed off: %+v", r)
	}
	if r := one(t, Darwin, "screen_lock", mp(ss("askForPassword", "1"))); r.Status != Error {
		t.Fatalf("no idle time: a pass without the fact is not a pass: %+v", r)
	}
	user := Inputs{"managed_policies": ran(), "screenlock": ran(osquery.Row{"enabled": "1", "grace_period": "0"})}
	if r := one(t, Darwin, "screen_lock", user); r.Status != Error {
		t.Fatalf("screenlock row alone cannot pass: %+v", r)
	}
	user["screenlock"] = ran(osquery.Row{"enabled": "0", "grace_period": "0"})
	if r := one(t, Darwin, "screen_lock", user); r.Status != Fail {
		t.Fatalf("screenlock disabled: %+v", r)
	}
	if r := one(t, Darwin, "screen_lock", Inputs{"managed_policies": ran(), "screenlock": ran()}); r.Status != Error {
		t.Fatalf("nothing readable: %+v", r)
	}
	if r := one(t, Windows, "screen_lock", Inputs{}); r.Status != NA {
		t.Fatalf("windows: %+v", r)
	}
}

func TestAntivirus(t *testing.T) {
	mac := one(t, Darwin, "antivirus", Inputs{"processes": ran(osquery.Row{"name": "falcond"}, osquery.Row{"name": "Finder"}), "xprotect_meta": ran(osquery.Row{"identifier": "x"})})
	if mac.Status != Pass || mac.Observed["third_party_count"] != 1 {
		t.Fatalf("mac edr: %+v", mac)
	}
	builtin := one(t, Darwin, "antivirus", Inputs{"processes": ran(osquery.Row{"name": "Finder"}), "xprotect_meta": ran(osquery.Row{"identifier": "x"})})
	if builtin.Status != Pass || builtin.Observed["third_party_count"] != 0 {
		t.Fatalf("xprotect only: %+v", builtin)
	}
	if r := one(t, Darwin, "antivirus", Inputs{"processes": ran(), "xprotect_meta": ran()}); r.Status != Fail {
		t.Fatalf("nothing: %+v", r)
	}
	win := one(t, Windows, "antivirus", Inputs{"windows_security_products": ran(
		osquery.Row{"type": "Antivirus", "name": "Windows Defender", "state": "On"},
		osquery.Row{"type": "Firewall", "name": "Windows Firewall", "state": "On"},
	)})
	if win.Status != Pass || win.Observed["third_party_count"] != 0 {
		t.Fatalf("defender: %+v", win)
	}
	if r := one(t, Windows, "antivirus", Inputs{"windows_security_products": ran(osquery.Row{"type": "Antivirus", "name": "Sophos", "state": "Off"})}); r.Status != Fail {
		t.Fatalf("av off: %+v", r)
	}
	if r := one(t, Linux, "antivirus", Inputs{"processes_linux": ran(osquery.Row{"name": "clamd"})}); r.Status != Pass {
		t.Fatalf("clamd: %+v", r)
	}
}

func TestPasswordManager(t *testing.T) {
	if r := one(t, Darwin, "password_manager", Inputs{"apps": ran(osquery.Row{"name": "1Password 7.app", "bundle_identifier": "com.agilebits.onepassword7"})}); r.Status != Pass {
		t.Fatalf("mac: %+v", r)
	}
	if r := one(t, Windows, "password_manager", Inputs{"programs": ran(osquery.Row{"name": "Bitwarden"})}); r.Status != Pass {
		t.Fatalf("windows: %+v", r)
	}
	if r := one(t, Linux, "password_manager", Inputs{"deb_packages": ran(osquery.Row{"name": "curl"}), "rpm_packages": ran()}); r.Status != Fail {
		t.Fatalf("linux without one: %+v", r)
	}
	// Both Linux package queries must have run: one alone could miss the other's packages.
	if r := one(t, Linux, "password_manager", Inputs{"deb_packages": ran(osquery.Row{"name": "keepassxc"})}); r.Status != Error {
		t.Fatalf("partial: %+v", r)
	}
}

func TestOSUpdates(t *testing.T) {
	wsc := func(v string) Result {
		return one(t, Windows, "os_updates", Inputs{"windows_security_center": ran(osquery.Row{"autoupdate": v})})
	}
	if wsc("Good").Status != Pass || wsc("Poor").Status != Fail || wsc("Not Monitored").Status != Error {
		t.Fatal("windows update mapping")
	}
	pref := func(rows ...osquery.Row) Inputs {
		return Inputs{"managed_policies": ran(), "software_update_prefs": ran(rows...)}
	}
	if r := one(t, Darwin, "os_updates", pref()); r.Status != Pass {
		t.Fatalf("defaults: %+v", r)
	}
	if r := one(t, Darwin, "os_updates", pref(osquery.Row{"key": "AutomaticCheckEnabled", "value": "0"})); r.Status != Fail {
		t.Fatalf("check off: %+v", r)
	}
	managed := Inputs{
		"managed_policies":      ran(osquery.Row{"domain": "com.apple.SoftwareUpdate", "name": "CriticalUpdateInstall", "value": "0"}),
		"software_update_prefs": ran(osquery.Row{"key": "CriticalUpdateInstall", "value": "1"}),
	}
	if r := one(t, Darwin, "os_updates", managed); r.Status != Fail {
		t.Fatalf("the MDM profile wins: %+v", r)
	}
}

func TestFirewall(t *testing.T) {
	alf := func(state string) string {
		return one(t, Darwin, "firewall", Inputs{"alf": ran(osquery.Row{"global_state": state})}).Status
	}
	if alf("1") != Pass || alf("2") != Pass || alf("0") != Fail {
		t.Fatal("alf mapping")
	}
	if r := one(t, Windows, "firewall", Inputs{"windows_security_center": ran(osquery.Row{"firewall": "Poor"})}); r.Status != Fail {
		t.Fatalf("windows: %+v", r)
	}
	ipt := func(rows ...osquery.Row) string {
		return one(t, Linux, "firewall", Inputs{"iptables": ran(rows...)}).Status
	}
	if ipt(osquery.Row{"filter_name": "filter", "chain": "INPUT", "policy": "DROP"}) != Pass {
		t.Fatal("drop policy")
	}
	if ipt(osquery.Row{"filter_name": "filter", "chain": "INPUT", "policy": "ACCEPT", "target": "ufw-before-input"}) != Pass {
		t.Fatal("ufw chains")
	}
	if ipt(osquery.Row{"filter_name": "filter", "chain": "INPUT", "policy": "ACCEPT", "target": ""}) != Fail {
		t.Fatal("accept everything")
	}
	if ipt() != Error {
		t.Fatal("nothing readable")
	}
}

func TestLocalAdmins(t *testing.T) {
	in := Inputs{
		"groups":      ran(osquery.Row{"gid": "80", "groupname": "admin"}, osquery.Row{"gid": "20", "groupname": "staff"}),
		"users":       ran(osquery.Row{"uid": "0", "username": "root"}, osquery.Row{"uid": "501", "username": "alice"}, osquery.Row{"uid": "502", "username": "it-admin"}, osquery.Row{"uid": "248", "username": "_mbsetupuser"}),
		"user_groups": ran(osquery.Row{"uid": "0", "gid": "80"}, osquery.Row{"uid": "501", "gid": "80"}, osquery.Row{"uid": "502", "gid": "80"}, osquery.Row{"uid": "248", "gid": "80"}, osquery.Row{"uid": "501", "gid": "20"}),
	}
	r := one(t, Darwin, "local_admins", in)
	if r.Status != Pass || r.Observed["admin_count"] != 2 {
		t.Fatalf("mac admins: %+v", r)
	}
	win := Inputs{
		"groups":      ran(osquery.Row{"gid": "544", "groupname": "Administrators", "group_sid": "S-1-5-32-544"}),
		"users":       ran(osquery.Row{"uid": "500", "username": "Administrator", "uuid": "S-1-5-21-1-2-3-500"}, osquery.Row{"uid": "1001", "username": "bob", "uuid": "S-1-5-21-1-2-3-1001"}),
		"user_groups": ran(osquery.Row{"uid": "500", "gid": "544"}, osquery.Row{"uid": "1001", "gid": "544"}),
	}
	if r := one(t, Windows, "local_admins", win); r.Observed["admin_count"] != 1 {
		t.Fatalf("windows excludes the built-in Administrator: %+v", r)
	}
	if r := one(t, Linux, "local_admins", Inputs{"groups": ran(), "users": ran(), "user_groups": ran()}); r.Status != Error {
		t.Fatalf("no admin group: %+v", r)
	}
}
