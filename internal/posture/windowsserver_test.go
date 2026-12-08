package posture

import (
	"strings"
	"testing"

	"github.com/episki/sensor/internal/osquery"
	"github.com/episki/sensor/internal/sqlguard"
)

// What osquery 5.24 returns on Windows Server 2016 (a lab domain controller
// with the firewall off, Defender real-time protection off and automatic
// updates off by policy): Security Center answers "Error" everywhere and lists
// no product.
var wscServer = osquery.Row{"antivirus": "Error", "autoupdate": "Error", "firewall": "Error",
	"internet_settings": "Error", "user_account_control": "Error", "windows_security_center_service": "Error"}

func reg(path, data string) osquery.Row {
	return osquery.Row{"path": path, "type": "REG_DWORD", "data": data}
}

func svc(name, startType, status string) osquery.Row {
	return osquery.Row{"name": name, "start_type": startType, "status": status}
}

func serverInputs(registry []osquery.Row, services []osquery.Row, processes ...osquery.Row) Inputs {
	return Inputs{
		"windows_security_center":   ran(wscServer),
		"windows_security_products": ran(),
		"windows_posture_registry":  ran(registry...),
		"windows_posture_services":  ran(services...),
		"processes_windows":         ran(processes...),
	}
}

var (
	labRegistry = []osquery.Row{
		reg(defenderRTP, "1"),
		reg(defenderRTPP, "1"),
		reg(auPolicy+"NoAutoUpdate", "1"),
		reg(fwLocal+`DomainProfile\EnableFirewall`, "0"),
		reg(fwLocal+`PublicProfile\EnableFirewall`, "0"),
		reg(fwLocal+`StandardProfile\EnableFirewall`, "0"),
	}
	labServices = []osquery.Row{
		svc("MpsSvc", "AUTO_START", "RUNNING"),
		svc("WinDefend", "AUTO_START", "RUNNING"),
		svc("wuauserv", "DISABLED", "STOPPED"),
	}
	healthyRegistry = []osquery.Row{
		reg(fwLocal+`DomainProfile\EnableFirewall`, "1"),
		reg(fwLocal+`PublicProfile\EnableFirewall`, "1"),
		reg(fwLocal+`StandardProfile\EnableFirewall`, "1"),
	}
	healthyServices = []osquery.Row{
		svc("MpsSvc", "AUTO_START", "RUNNING"),
		svc("WinDefend", "AUTO_START", "RUNNING"),
		svc("wuauserv", "DEMAND_START", "STOPPED"),
	}
)

func TestWindowsServerLabFailsAllThree(t *testing.T) {
	in := serverInputs(labRegistry, labServices, osquery.Row{"name": "MsMpEng.exe"})
	for check, want := range map[string]string{
		"firewall":   "off for the domain, private and public profiles",
		"os_updates": "wuauserv) is disabled",
		"antivirus":  "real-time protection off",
	} {
		r := one(t, Windows, check, in)
		if r.Status != Fail || !strings.Contains(r.Details, want) {
			t.Errorf("%s: got %s %q, want fail containing %q", check, r.Status, r.Details, want)
		}
	}
}

func TestWindowsServerHealthyPasses(t *testing.T) {
	in := serverInputs(healthyRegistry, healthyServices)
	for _, check := range []string{"firewall", "os_updates", "antivirus"} {
		if r := one(t, Windows, check, in); r.Status != Pass {
			t.Errorf("%s: got %s %q, want pass", check, r.Status, r.Details)
		}
	}
	av := one(t, Windows, "antivirus", in)
	if av.Observed["third_party_count"] != 0 || !strings.Contains(av.Details, "Microsoft Defender Antivirus (built-in)") {
		t.Errorf("Defender is built-in: %+v", av)
	}
}

func TestWindowsServerGroupPolicyWinsOverLocal(t *testing.T) {
	// Local switches on, Group Policy turns the public profile and
	// real-time protection off.
	registry := append(append([]osquery.Row(nil), healthyRegistry...),
		reg(fwPolicy+`PublicProfile\EnableFirewall`, "0"),
		reg(defenderRTP, "0"),
		reg(defenderRTPP, "1"),
	)
	in := serverInputs(registry, healthyServices)
	if r := one(t, Windows, "firewall", in); r.Status != Fail || !strings.Contains(r.Details, "public profile") {
		t.Errorf("firewall: %s %q", r.Status, r.Details)
	}
	if r := one(t, Windows, "antivirus", in); r.Status != Fail {
		t.Errorf("antivirus: policy turns real-time protection off: %s %q", r.Status, r.Details)
	}
	// And a policy can turn a profile on over a local off.
	registry = []osquery.Row{
		reg(fwLocal+`DomainProfile\EnableFirewall`, "0"),
		reg(fwLocal+`PublicProfile\EnableFirewall`, "0"),
		reg(fwLocal+`StandardProfile\EnableFirewall`, "0"),
		reg(fwPolicy+`DomainProfile\EnableFirewall`, "1"),
		reg(fwPolicy+`PrivateProfile\EnableFirewall`, "1"),
		reg(fwPolicy+`PublicProfile\EnableFirewall`, "1"),
	}
	if r := one(t, Windows, "firewall", serverInputs(registry, healthyServices)); r.Status != Pass {
		t.Errorf("firewall on by policy: %s %q", r.Status, r.Details)
	}
}

func TestWindowsServerFirewallServiceStopped(t *testing.T) {
	services := []osquery.Row{svc("MpsSvc", "DISABLED", "STOPPED"), svc("WinDefend", "AUTO_START", "RUNNING")}
	if r := one(t, Windows, "firewall", serverInputs(healthyRegistry, services)); r.Status != Fail || !strings.Contains(r.Details, "MpsSvc") {
		t.Errorf("got %s %q", r.Status, r.Details)
	}
}

func TestWindowsServerUpdatePolicies(t *testing.T) {
	for opt, want := range map[string]string{"1": Fail, "2": Fail, "3": Pass, "4": Pass} {
		registry := append(append([]osquery.Row(nil), healthyRegistry...), reg(auPolicy+"AUOptions", opt))
		r := one(t, Windows, "os_updates", serverInputs(registry, healthyServices))
		if r.Status != want {
			t.Errorf("AUOptions %s: got %s %q, want %s", opt, r.Status, r.Details, want)
		}
	}
	registry := append(append([]osquery.Row(nil), healthyRegistry...), reg(auPolicy+"UseWUServer", "1"))
	if r := one(t, Windows, "os_updates", serverInputs(registry, healthyServices)); r.Status != Pass || r.Observed["wsus"] != true {
		t.Errorf("WSUS-managed: %s %+v", r.Status, r.Observed)
	}
}

func TestWindowsServerThirdPartyEDR(t *testing.T) {
	// Defender off (as on most servers running another EDR), CrowdStrike on.
	registry := append(append([]osquery.Row(nil), healthyRegistry...), reg(defenderRTP, "1"))
	r := one(t, Windows, "antivirus", serverInputs(registry, healthyServices, osquery.Row{"name": "CSFalconService.exe"}))
	if r.Status != Pass || r.Observed["third_party_count"] != 1 || !strings.Contains(r.Details, "CrowdStrike Falcon") {
		t.Errorf("got %s %q %+v", r.Status, r.Details, r.Observed)
	}
}

func TestWindowsServerRegistryRefused(t *testing.T) {
	// A sensor whose guard refused the pinned query still reads the services:
	// a disabled update service fails, the firewall cannot be judged.
	in := serverInputs(nil, labServices)
	in["windows_posture_registry"] = Query{Err: "refused by the guard"}
	if r := one(t, Windows, "os_updates", in); r.Status != Fail {
		t.Errorf("os_updates: %s %q", r.Status, r.Details)
	}
	if r := one(t, Windows, "firewall", in); r.Status != Error {
		t.Errorf("firewall: %s %q", r.Status, r.Details)
	}
}

// Without the services query, or without the service's row, the registry
// alone cannot pass the firewall or updates; a confirmed failure still fails.
func TestWindowsServerServiceUnknown(t *testing.T) {
	failed := serverInputs(healthyRegistry, nil)
	failed["windows_posture_services"] = Query{Err: "query failed"}
	noRows := serverInputs(healthyRegistry, []osquery.Row{svc("WinDefend", "AUTO_START", "RUNNING")})
	for name, in := range map[string]Inputs{"services failed": failed, "no service row": noRows} {
		for _, check := range []string{"firewall", "os_updates"} {
			if r := one(t, Windows, check, in); r.Status != Error {
				t.Errorf("%s, %s: got %s %q, want error", name, check, r.Status, r.Details)
			}
		}
	}
	off := serverInputs(labRegistry, nil)
	off["windows_posture_services"] = Query{Err: "query failed"}
	for _, check := range []string{"firewall", "os_updates"} {
		if r := one(t, Windows, check, off); r.Status != Fail {
			t.Errorf("%s: off in the registry still fails: %s %q", check, r.Status, r.Details)
		}
	}
}

// Antivirus fails only when both paths rule protection out; missing evidence
// for either one is an error, and either one confirmed passes.
func TestWindowsServerAntivirusEvidence(t *testing.T) {
	rtpOff := append(append([]osquery.Row(nil), healthyRegistry...), reg(defenderRTP, "1"))

	noProcs := serverInputs(rtpOff, healthyServices)
	noProcs["processes_windows"] = Query{Err: "query failed"}
	if r := one(t, Windows, "antivirus", noProcs); r.Status != Error || !strings.Contains(r.Details, "processes") {
		t.Errorf("processes failed: %s %q", r.Status, r.Details)
	}

	for _, q := range []string{"windows_posture_services", "windows_posture_registry"} {
		in := serverInputs(rtpOff, healthyServices)
		in[q] = Query{Err: "query failed"}
		if r := one(t, Windows, "antivirus", in); r.Status != Error || !strings.Contains(r.Details, "Defender") {
			t.Errorf("%s failed: %s %q", q, r.Status, r.Details)
		}
	}

	// Defender's absence is known from the services list alone.
	noDefender := serverInputs(nil, []osquery.Row{svc("MpsSvc", "AUTO_START", "RUNNING")})
	noDefender["windows_posture_registry"] = Query{Err: "refused by the guard"}
	if r := one(t, Windows, "antivirus", noDefender); r.Status != Fail || !strings.Contains(r.Details, "not installed") {
		t.Errorf("Defender not installed: %s %q", r.Status, r.Details)
	}

	// Defender confirmed on passes even when the process list failed.
	defenderOn := serverInputs(healthyRegistry, healthyServices)
	defenderOn["processes_windows"] = Query{Err: "query failed"}
	if r := one(t, Windows, "antivirus", defenderOn); r.Status != Pass {
		t.Errorf("Defender on: %s %q", r.Status, r.Details)
	}
}

// A known EDR process passes even when only the process list ran.
func TestWindowsServerProcessOnlyEDR(t *testing.T) {
	in := Inputs{
		"windows_security_center":   ran(wscServer),
		"windows_security_products": ran(),
		"windows_posture_registry":  Query{Err: "refused by the guard"},
		"windows_posture_services":  Query{Err: "query failed"},
		"processes_windows":         ran(osquery.Row{"name": "CSFalconService.exe"}),
	}
	if r := one(t, Windows, "antivirus", in); r.Status != Pass || !strings.Contains(r.Details, "CrowdStrike Falcon") {
		t.Errorf("got %s %q", r.Status, r.Details)
	}
	// With no known process, Security Center's empty list still decides.
	in["processes_windows"] = ran(osquery.Row{"name": "explorer.exe"})
	if r := one(t, Windows, "antivirus", in); r.Status != Fail {
		t.Errorf("no EDR: got %s %q", r.Status, r.Details)
	}
}

// A Windows client keeps Security Center's verdict, whatever the registry
// says, and a core without the new queries changes nothing.
func TestWindowsClientKeepsSecurityCenter(t *testing.T) {
	wscGood := osquery.Row{"autoupdate": "Good", "firewall": "Good"}
	in := serverInputs(labRegistry, labServices)
	in["windows_security_center"] = ran(wscGood)
	in["windows_security_products"] = ran(osquery.Row{"type": "Antivirus", "name": "Windows Defender", "state": "On"})
	for _, check := range []string{"firewall", "os_updates", "antivirus"} {
		if r := one(t, Windows, check, in); r.Status != Pass {
			t.Errorf("%s: Security Center decides on a client: %s %q", check, r.Status, r.Details)
		}
	}
	old := Inputs{
		"windows_security_center":   ran(wscServer),
		"windows_security_products": ran(),
	}
	if r := one(t, Windows, "firewall", old); r.Status != Error {
		t.Errorf("without the new queries the old answer stands: %s %q", r.Status, r.Details)
	}
}

func TestWindowsServerPathsArePinned(t *testing.T) {
	pinned := map[string]bool{}
	for _, p := range sqlguard.WindowsPostureRegistryPaths {
		pinned[p] = true
	}
	for _, p := range windowsServerRegistryPaths {
		if !pinned[p] {
			t.Errorf("%s is read but not in the pinned query", p)
		}
	}
	if len(windowsServerRegistryPaths) != len(sqlguard.WindowsPostureRegistryPaths) {
		t.Errorf("the pinned query reads %d paths, the evaluator %d", len(sqlguard.WindowsPostureRegistryPaths), len(windowsServerRegistryPaths))
	}
}
