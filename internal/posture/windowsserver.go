package posture

import (
	"sort"
	"strconv"
	"strings"

	"github.com/episki/sensor/internal/osquery"
)

// Windows without Security Center.
//
// Windows Security Center (wscsvc) exists on Windows clients only. On Windows
// Server osquery's windows_security_center reports "Error" in every column
// and windows_security_products is empty, so the firewall, update and
// antivirus checks could only ever say error (or, for antivirus, a false
// fail). There they read the same facts from where Windows keeps them:
//
//   - windows_posture_services: the state of MpsSvc (firewall), WinDefend
//     (Microsoft Defender Antivirus) and wuauserv (Windows Update);
//   - windows_posture_registry: the pinned registry query
//     (sqlguard.WindowsPostureRegistryPaths: on/off switches, nothing else);
//   - processes_windows: running process names, for third-party AV / EDR,
//     which on a server rarely registers with Security Center.
//
// They decide a check only where Security Center does not: a client keeps
// its Security Center verdict.

// windowsServerInputs reports whether any Security Center substitute ran.
func windowsServerInputs(rows map[string][]osquery.Row) bool {
	_, svc := rows["windows_posture_services"]
	_, reg := rows["windows_posture_registry"]
	return svc || reg
}

// wscDecides reports whether Security Center gave a usable value for field.
func wscDecides(wsc []osquery.Row, field string) bool {
	if len(wsc) == 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(wsc[0][field])) {
	case "good", "poor", "snoozed":
		return true
	}
	return false
}

func wscListsAntivirus(products []osquery.Row) bool {
	for _, p := range products {
		if strings.EqualFold(p["type"], "Antivirus") {
			return true
		}
	}
	return false
}

// winRegistry is the pinned query's rows by lowercase path. Only values that
// exist have a row.
type winRegistry map[string]string

func readWinRegistry(rows []osquery.Row) winRegistry {
	out := winRegistry{}
	for _, r := range rows {
		out[strings.ToLower(r["path"])] = strings.TrimSpace(r["data"])
	}
	return out
}

func (r winRegistry) dword(path string) (int, bool) {
	v, ok := r[strings.ToLower(path)]
	if !ok {
		return 0, false
	}
	return intValue(v)
}

// policyOr returns the Group Policy value when it is set, else the local one:
// Windows applies a policy over the local setting.
func (r winRegistry) policyOr(policy, local string) (int, bool) {
	if v, ok := r.dword(policy); ok {
		return v, true
	}
	return r.dword(local)
}

// winService is one row of windows_posture_services.
type winService struct{ status, startType string }

func readWinServices(rows []osquery.Row) map[string]winService {
	out := map[string]winService{}
	for _, r := range rows {
		out[strings.ToLower(r["name"])] = winService{
			status:    strings.ToUpper(strings.TrimSpace(r["status"])),
			startType: strings.ToUpper(strings.TrimSpace(r["start_type"])),
		}
	}
	return out
}

const (
	hklm         = `HKEY_LOCAL_MACHINE\`
	fwLocal      = hklm + `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`
	fwPolicy     = hklm + `SOFTWARE\Policies\Microsoft\WindowsFirewall\`
	defenderRTP  = hklm + `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring`
	defenderRTPP = hklm + `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring`
	defenderOffP = hklm + `SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware`
	auPolicy     = hklm + `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\`
)

// windowsServerFirewall: every profile must be on (a policy value over the
// local one), and the firewall service must be reported running: the
// registry switches alone do not show that anything filters traffic.
func windowsServerFirewall(rows map[string][]osquery.Row) (string, string, map[string]any) {
	_, haveReg := rows["windows_posture_registry"]
	svcRows, haveSvc := rows["windows_posture_services"]
	observed := map[string]any{"source": "registry"}
	running := false
	if haveSvc {
		if s, ok := readWinServices(svcRows)["mpssvc"]; ok {
			observed["service_status"] = s.status
			if s.status != "RUNNING" {
				return Fail, "The Windows Defender Firewall service (MpsSvc) is not running, so no profile filters traffic.", observed
			}
			running = true
		}
	}
	if !haveReg {
		return Error, "Windows Security Center is not available here (Windows Server) and the firewall's registry settings were not read.", nil
	}
	reg := readWinRegistry(rows["windows_posture_registry"])
	profiles := []struct{ name, policy, local string }{
		{"domain", "DomainProfile", "DomainProfile"},
		{"private", "PrivateProfile", "StandardProfile"},
		{"public", "PublicProfile", "PublicProfile"},
	}
	var off, unknown []string
	for _, p := range profiles {
		v, ok := reg.policyOr(fwPolicy+p.policy+`\EnableFirewall`, fwLocal+p.local+`\EnableFirewall`)
		if !ok {
			unknown = append(unknown, p.name)
			continue
		}
		observed[p.name+"_profile"] = v != 0
		if v == 0 {
			off = append(off, p.name)
		}
	}
	switch {
	case len(off) > 0:
		return Fail, "Windows Firewall is off for the " + joinProfiles(off) + ".", observed
	case len(unknown) > 0:
		return Error, "Windows Firewall's setting is not readable for the " + joinProfiles(unknown) + ".", nil
	case !running:
		return Error, "Windows Firewall is on for every profile, but the state of its service (MpsSvc) was not reported.", nil
	}
	return Pass, "Windows Firewall is on for the domain, private and public profiles.", observed
}

func joinProfiles(names []string) string {
	if len(names) == 1 {
		return names[0] + " profile"
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1] + " profiles"
}

// windowsServerUpdates: the Windows Update service must be reported and not
// disabled, and Group Policy must not turn automatic updates off or leave
// them at notify-only. With no policy, Windows updates automatically.
func windowsServerUpdates(rows map[string][]osquery.Row) (string, string, map[string]any) {
	_, haveReg := rows["windows_posture_registry"]
	svcRows, haveSvc := rows["windows_posture_services"]
	observed := map[string]any{"source": "registry"}
	configured := false
	if haveSvc {
		if s, ok := readWinServices(svcRows)["wuauserv"]; ok {
			observed["service_start_type"] = s.startType
			if s.startType == "DISABLED" {
				return Fail, "The Windows Update service (wuauserv) is disabled.", observed
			}
			configured = true
		}
	}
	if !haveReg {
		return Error, "Windows Security Center is not available here (Windows Server) and Windows Update's policy was not read.", nil
	}
	reg := readWinRegistry(rows["windows_posture_registry"])
	if v, ok := reg.dword(auPolicy + "UseWUServer"); ok {
		observed["wsus"] = v == 1
	}
	if v, ok := reg.dword(auPolicy + "NoAutoUpdate"); ok && v == 1 {
		observed["automatic_updates"] = false
		return Fail, "Automatic updates are turned off by Group Policy (NoAutoUpdate).", observed
	}
	if v, ok := reg.dword(auPolicy + "AUOptions"); ok {
		observed["au_options"] = v
		if v == 1 || v == 2 {
			observed["automatic_updates"] = false
			return Fail, "Group Policy only notifies about updates (AUOptions " + strconv.Itoa(v) + "); nothing downloads or installs on its own.", observed
		}
	}
	if !configured {
		return Error, "No policy turns automatic updates off, but the Windows Update service's (wuauserv) configuration was not reported.", nil
	}
	observed["automatic_updates"] = true
	return Pass, "Automatic updates are on (no policy turns them off).", observed
}

// windowsServerAntivirus: a known AV / EDR process is running, or Microsoft
// Defender Antivirus is running with real-time protection on. Either one,
// confirmed, passes; to fail, both must be ruled out, so a missing input
// leaves the check at error.
func windowsServerAntivirus(rows map[string][]osquery.Row) (string, string, map[string]any) {
	procRows, haveProc := rows["processes_windows"]
	third := runningProducts(procRows)
	products := append([]string(nil), third...)
	defender, known, why := defenderState(rows)
	if defender {
		products = append(products, "Microsoft Defender Antivirus (built-in)")
	}
	sort.Strings(products)
	if len(products) > 0 {
		return Pass, "Running: " + strings.Join(products, ", ") + ".", map[string]any{"products": capNames(products), "third_party_count": len(third)}
	}
	var missing []string
	if !haveProc {
		missing = append(missing, "the running processes were not reported")
	}
	if !known {
		missing = append(missing, "Microsoft Defender Antivirus's state was not reported")
	}
	if len(missing) > 0 {
		return Error, "No antivirus or EDR is confirmed running, but " + strings.Join(missing, " and ") + ".", nil
	}
	return Fail, "No antivirus or EDR is running; " + why + ".", map[string]any{"products": []string{}, "third_party_count": 0}
}

// defenderState reports whether Defender protects in real time, whether the
// inputs establish that either way, and if it does not protect, why.
func defenderState(rows map[string][]osquery.Row) (on, known bool, why string) {
	svcRows, haveSvc := rows["windows_posture_services"]
	if !haveSvc {
		return false, false, ""
	}
	// The services query lists every service, so no WinDefend row means
	// Defender is not installed (Windows Server without the feature).
	s, ok := readWinServices(svcRows)["windefend"]
	if !ok {
		return false, true, "Microsoft Defender Antivirus is not installed"
	}
	if s.status != "RUNNING" {
		return false, true, "Microsoft Defender Antivirus is not running"
	}
	regRows, haveReg := rows["windows_posture_registry"]
	if !haveReg {
		return false, false, ""
	}
	reg := readWinRegistry(regRows)
	if v, ok := reg.dword(defenderOffP); ok && v == 1 {
		return false, true, "Microsoft Defender Antivirus is turned off by Group Policy"
	}
	if v, ok := reg.policyOr(defenderRTPP, defenderRTP); ok && v == 1 {
		return false, true, "Microsoft Defender Antivirus is running with real-time protection off"
	}
	return true, true, ""
}

// The registry paths read here must all be in the pinned query; a test holds
// them to it.
var windowsServerRegistryPaths = func() []string {
	var out []string
	for _, p := range []string{"DomainProfile", "StandardProfile", "PublicProfile"} {
		out = append(out, fwLocal+p+`\EnableFirewall`)
	}
	for _, p := range []string{"DomainProfile", "PrivateProfile", "PublicProfile"} {
		out = append(out, fwPolicy+p+`\EnableFirewall`)
	}
	return append(out, defenderRTP, defenderRTPP, defenderOffP,
		auPolicy+"NoAutoUpdate", auPolicy+"AUOptions", auPolicy+"UseWUServer")
}()
