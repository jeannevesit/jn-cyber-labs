// JN Sentinel Native Go Agent — Zero-Dependency Cross-Platform Defensive Scanner.
// Cross-compiles cleanly to macOS (arm64/amd64), Windows (arm64/amd64), and Linux.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type HostProfile struct {
	Hostname      string `json:"hostname"`
	OSName        string `json:"os_name"`
	OSRelease     string `json:"os_release"`
	OSVersion     string `json:"os_version"`
	Architecture  string `json:"architecture"`
	PythonVersion string `json:"python_version"`
	LocalIP       string `json:"local_ip"`
}

type Finding struct {
	Tool           string         `json:"tool"`
	Title          string         `json:"title"`
	Severity       string         `json:"severity"`
	Description    string         `json:"description"`
	Source         string         `json:"source,omitempty"`
	Destination    string         `json:"destination,omitempty"`
	Protocol       string         `json:"protocol,omitempty"`
	Evidence       map[string]any `json:"evidence"`
	Recommendation string         `json:"recommendation,omitempty"`
	Timestamp      string         `json:"timestamp"`
}

type RemediationAction struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Ecosystem      string   `json:"ecosystem"`
	Package        *string  `json:"package"`
	Command        []string `json:"command"`
	DisplayCommand string   `json:"display_command"`
	RequiresAdmin  bool     `json:"requires_admin"`
	AutoApplicable bool     `json:"auto_applicable"`
	RiskNote       string   `json:"risk_note"`
}

type HostScanReport struct {
	Host                  HostProfile         `json:"host"`
	ScannedAt             string              `json:"scanned_at"`
	CheckedPythonPackages int                 `json:"checked_python_packages"`
	CheckedOSPackages     int                 `json:"checked_os_packages"`
	CVELookupEnabled      bool                `json:"cve_lookup_enabled"`
	Findings              []Finding           `json:"findings"`
	Remediations          []RemediationAction `json:"remediations"`
}

type riskyPortMeta struct {
	service string
	sev     string
	rec     string
}

var riskyPorts = map[int]riskyPortMeta{
	21:   {"FTP", "high", "Disable FTP and migrate to SFTP."},
	23:   {"Telnet", "critical", "Disable Telnet immediately and enforce SSH."},
	445:  {"SMB", "high", "Restrict SMB to segmented VLANs and enforce SMBv3 signing."},
	3306: {"MySQL", "high", "Bind MySQL to localhost or private subnet."},
	3389: {"RDP", "high", "Restrict RDP behind VPN/Zero Trust and enforce MFA."},
	5432: {"PostgreSQL", "high", "Bind PostgreSQL to localhost or private subnet with TLS."},
	5900: {"VNC", "high", "Disable public VNC or tunnel strictly over SSH/VPN."},
	6379: {"Redis", "critical", "Bind Redis to 127.0.0.1 and require AUTH/ACL."},
}

var safePkgRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]+$`)
var safeWingetIDRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._+-]*\.[A-Za-z0-9._+-]+$`)
var numericVersionRe = regexp.MustCompile(`^\d+(\.\d+)+$`)
var lsofListenRe = regexp.MustCompile(`([*\[\]0-9a-fA-F.:]+):(\d+)\s+\(LISTEN\)`)

func runCmd(timeout time.Duration, name string, args ...string) (int, string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	rc := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			rc = exitErr.ExitCode()
		} else {
			rc = -1
		}
	}
	return rc, strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String())
}

func getLocalIP() string {
	conn, err := net.DialTimeout("udp", "10.255.255.255:1", time.Second)
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.IP.String()
	}
	return "127.0.0.1"
}

func newFinding(hostname, title, sev, desc, rec string) Finding {
	return Finding{
		Tool:           "jn-sentinel",
		Title:          title,
		Severity:       sev,
		Description:    desc,
		Source:         hostname,
		Evidence:       map[string]any{},
		Recommendation: rec,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
	}
}

func scanMacOS(hostname string) ([]Finding, []RemediationAction, int) {
	var findings []Finding
	var rems []RemediationAction
	osPkgs := 0

	fw := "/usr/libexec/ApplicationFirewall/socketfilterfw"
	if rc, out, _ := runCmd(8*time.Second, fw, "--getglobalstate"); rc == 0 {
		low := strings.ToLower(out)
		if strings.Contains(low, "disabled") || strings.Contains(low, "state = 0") {
			findings = append(findings, newFinding(
				hostname,
				"macOS Application Firewall is disabled",
				"high",
				fmt.Sprintf("socketfilterfw reports firewall disabled on %s: %q.", hostname, out),
				"Enable macOS Firewall in System Settings -> Network -> Firewall.",
			))
			rems = append(rems, RemediationAction{
				ID:             "macos-enable-firewall",
				Title:          "Enable macOS Application Firewall (manual admin step)",
				Ecosystem:      "os",
				Command:        []string{"sudo", fw, "--setglobalstate", "on"},
				DisplayCommand: fmt.Sprintf("sudo %s --setglobalstate on", fw),
				RequiresAdmin:  true,
				AutoApplicable: false,
				RiskNote:       "Requires administrator privileges.",
			})
		}
	}

	if rc, out, errOut := runCmd(8*time.Second, "spctl", "--status"); rc == 0 {
		if strings.Contains(strings.ToLower(out+" "+errOut), "assessments disabled") {
			findings = append(findings, newFinding(
				hostname,
				"macOS Gatekeeper assessments disabled",
				"high",
				"Gatekeeper is disabled, allowing unsigned binaries without warning.",
				"Re-enable Gatekeeper via 'sudo spctl --master-enable'.",
			))
		}
	}

	if rc, out, _ := runCmd(8*time.Second, "csrutil", "status"); rc == 0 {
		if strings.Contains(strings.ToLower(out), "disabled") {
			findings = append(findings, newFinding(
				hostname,
				"macOS System Integrity Protection (SIP) disabled",
				"critical",
				"SIP is disabled, reducing kernel and system directory protection.",
				"Reboot into macOS Recovery and run 'csrutil enable'.",
			))
		}
	}

	if rc, out, _ := runCmd(8*time.Second, "fdesetup", "status"); rc == 0 {
		if strings.Contains(strings.ToLower(out), "filevault is off") {
			findings = append(findings, newFinding(
				hostname,
				"macOS FileVault disk encryption is OFF",
				"high",
				"Full-disk encryption is disabled.",
				"Enable FileVault in System Settings -> Privacy & Security -> FileVault.",
			))
		}
	}

	if _, err := exec.LookPath("brew"); err == nil {
		if rc, out, _ := runCmd(20*time.Second, "brew", "outdated", "--json=v2"); rc == 0 && out != "" {
			var parsed struct {
				Formulae []struct {
					Name              string   `json:"name"`
					InstalledVersions []string `json:"installed_versions"`
					CurrentVersion    string   `json:"current_version"`
				} `json:"formulae"`
				Casks []any `json:"casks"`
			}
			if json.Unmarshal([]byte(out), &parsed) == nil {
				osPkgs = len(parsed.Formulae) + len(parsed.Casks)
				for i, item := range parsed.Formulae {
					if i >= 15 || !safePkgRe.MatchString(item.Name) {
						continue
					}
					inst := strings.Join(item.InstalledVersions, ", ")
					pkg := item.Name
					findings = append(findings, newFinding(
						hostname,
						fmt.Sprintf("Outdated Homebrew formula: %s (%s -> %s)", pkg, inst, item.CurrentVersion),
						"low",
						fmt.Sprintf("Package '%s' is behind upstream release %s.", pkg, item.CurrentVersion),
						fmt.Sprintf("Upgrade with 'brew upgrade %s'.", pkg),
					))
					rems = append(rems, RemediationAction{
						ID:             "brew-upgrade-" + pkg,
						Title:          fmt.Sprintf("Upgrade Homebrew formula '%s'", pkg),
						Ecosystem:      "homebrew",
						Package:        &pkg,
						Command:        []string{"brew", "upgrade", pkg},
						DisplayCommand: "brew upgrade " + pkg,
						RequiresAdmin:  false,
						AutoApplicable: true,
						RiskNote:       "Upgrades formula in Homebrew.",
					})
				}
			}
		}
	}

	return findings, rems, osPkgs
}

func scanWindows(hostname string) ([]Finding, []RemediationAction, int) {
	var findings []Finding
	var rems []RemediationAction
	osPkgs := 0

	ps := "powershell"
	if _, err := exec.LookPath(ps); err != nil {
		ps = "pwsh"
	}

	if rc, out, _ := runCmd(12*time.Second, ps, "-NoProfile", "-Command",
		"Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json"); rc == 0 && out != "" {
		var profiles []map[string]any
		if strings.HasPrefix(out, "{") {
			var single map[string]any
			if json.Unmarshal([]byte(out), &single) == nil {
				profiles = []map[string]any{single}
			}
		} else {
			_ = json.Unmarshal([]byte(out), &profiles)
		}
		for _, prof := range profiles {
			enabled, _ := prof["Enabled"].(bool)
			if !enabled {
				pname := fmt.Sprint(prof["Name"])
				findings = append(findings, newFinding(
					hostname,
					fmt.Sprintf("Windows Firewall profile '%s' is disabled", pname),
					"high",
					fmt.Sprintf("Firewall profile '%s' is disabled on %s.", pname, hostname),
					fmt.Sprintf("Enable profile via Set-NetFirewallProfile -Profile %s -Enabled True.", pname),
				))
			}
		}
	}

	if rc, out, _ := runCmd(12*time.Second, ps, "-NoProfile", "-Command",
		"Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled | ConvertTo-Json"); rc == 0 && out != "" {
		var st map[string]any
		if json.Unmarshal([]byte(out), &st) == nil {
			if enabled, ok := st["RealTimeProtectionEnabled"].(bool); ok && !enabled {
				findings = append(findings, newFinding(
					hostname,
					"Windows Defender Real-Time Protection disabled",
					"critical",
					fmt.Sprintf("Microsoft Defender Real-Time Protection is OFF on %s.", hostname),
					"Enable Microsoft Defender Real-Time Protection immediately.",
				))
			}
		}
	}

	if rc, out, _ := runCmd(10*time.Second, ps, "-NoProfile", "-Command",
		"(Get-SmbServerConfiguration).EnableSMB1Protocol"); rc == 0 && strings.EqualFold(out, "true") {
		findings = append(findings, newFinding(
			hostname,
			"Legacy SMBv1 protocol enabled on Windows",
			"critical",
			"SMBv1 is deprecated and exposed to severe legacy vulnerabilities.",
			"Disable SMBv1 via 'Set-SmbServerConfiguration -EnableSMB1Protocol $false'.",
		))
	}

	if _, err := exec.LookPath("winget"); err == nil {
		if rc, out, _ := runCmd(25*time.Second, "winget", "upgrade", "--accept-source-agreements"); rc == 0 && out != "" {
			splitRe := regexp.MustCompile(`\s{2,}`)
			for _, line := range strings.Split(out, "\n") {
				parts := splitRe.Split(strings.TrimSpace(line), -1)
				if len(parts) >= 4 && safeWingetIDRe.MatchString(parts[1]) && !numericVersionRe.MatchString(parts[1]) {
					pkgID := parts[1]
					osPkgs++
					findings = append(findings, newFinding(
						hostname,
						fmt.Sprintf("Outdated Windows package: %s", pkgID),
						"low",
						fmt.Sprintf("winget reports update for '%s' (%s -> %s).", pkgID, parts[2], parts[3]),
						fmt.Sprintf("Upgrade via 'winget upgrade --id %s --exact'.", pkgID),
					))
					rems = append(rems, RemediationAction{
						ID:             "winget-upgrade-" + pkgID,
						Title:          fmt.Sprintf("Upgrade Windows package '%s'", pkgID),
						Ecosystem:      "winget",
						Package:        &pkgID,
						Command:        []string{"winget", "upgrade", "--id", pkgID, "--exact", "--accept-package-agreements"},
						DisplayCommand: fmt.Sprintf("winget upgrade --id %s --exact", pkgID),
						RequiresAdmin:  false,
						AutoApplicable: true,
						RiskNote:       "Upgrades package via winget.",
					})
				}
			}
		}
	}

	return findings, rems, osPkgs
}

func scanListeningPorts(hostname string) []Finding {
	var findings []Finding
	seen := map[int]bool{}

	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		if rc, out, _ := runCmd(10*time.Second, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN"); rc == 0 {
			for _, line := range strings.Split(out, "\n") {
				m := lsofListenRe.FindStringSubmatch(line)
				if len(m) != 3 {
					continue
				}
				addr := m[1]
				port, err := strconv.Atoi(m[2])
				if err != nil || seen[port] {
					continue
				}
				meta, risky := riskyPorts[port]
				if risky && (addr == "*" || addr == "0.0.0.0" || addr == "[::]" || addr == "::") {
					seen[port] = true
					f := newFinding(
						hostname,
						fmt.Sprintf("Sensitive service '%s' listening on all interfaces (:%d)", meta.service, port),
						meta.sev,
						fmt.Sprintf("Host %s exposes port %d (%s) on '%s'.", hostname, port, meta.service, addr),
						meta.rec,
					)
					f.Destination = fmt.Sprintf("%s:%d", addr, port)
					f.Protocol = "TCP"
					findings = append(findings, f)
				}
			}
		}
	} else if runtime.GOOS == "windows" {
		if rc, out, _ := runCmd(10*time.Second, "netstat", "-ano", "-p", "TCP"); rc == 0 {
			for _, line := range strings.Split(out, "\n") {
				if !strings.Contains(line, "LISTENING") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) < 4 {
					continue
				}
				idx := strings.LastIndex(fields[1], ":")
				if idx <= 0 {
					continue
				}
				addr := fields[1][:idx]
				port, err := strconv.Atoi(fields[1][idx+1:])
				if err != nil || seen[port] {
					continue
				}
				meta, risky := riskyPorts[port]
				if risky && (addr == "0.0.0.0" || addr == "[::]") {
					seen[port] = true
					f := newFinding(
						hostname,
						fmt.Sprintf("Sensitive service '%s' listening on all interfaces (:%d)", meta.service, port),
						meta.sev,
						fmt.Sprintf("Windows host %s exposes port %d (%s) on '%s'.", hostname, port, meta.service, addr),
						meta.rec,
					)
					f.Destination = fmt.Sprintf("%s:%d", addr, port)
					f.Protocol = "TCP"
					findings = append(findings, f)
				}
			}
		}
	}

	return findings
}

func osDisplayName() string {
	switch runtime.GOOS {
	case "darwin":
		return "Darwin"
	case "windows":
		return "Windows"
	default:
		return "Linux"
	}
}

func pushToNexus(baseURL string, body []byte) error {
	endpoint := strings.TrimRight(baseURL, "/") + "/api/sentinel/ingest"
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	fmt.Printf("[OK] Pushed report to %s: %s\n", endpoint, strings.TrimSpace(string(respBody)))
	return nil
}

func loadDefaultPushURL() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	cfgPath := filepath.Join(filepath.Dir(exe), "jn-nexus-url.txt")
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

type PatchJob struct {
	JobID          string `json:"job_id"`
	Hostname       string `json:"hostname"`
	ActionID       string `json:"action_id"`
	Ecosystem      string `json:"ecosystem"`
	Package        string `json:"package"`
	DisplayCommand string `json:"display_command"`
	Status         string `json:"status"`
}

func executeAllowedPackagePatch(ecosystem, pkg string, dryRun bool) (bool, string) {
	var cmdName string
	var args []string

	switch ecosystem {
	case "winget":
		if runtime.GOOS != "windows" {
			return false, "winget patches only run on Windows hosts"
		}
		if !safeWingetIDRe.MatchString(pkg) || numericVersionRe.MatchString(pkg) {
			return false, fmt.Sprintf("blocked non-allowlisted winget package ID: %q", pkg)
		}
		cmdName = "winget"
		args = []string{
			"upgrade", "--id", pkg, "--exact", "--silent",
			"--accept-package-agreements", "--accept-source-agreements",
		}
	case "homebrew":
		if runtime.GOOS != "darwin" {
			return false, "homebrew patches only run on macOS hosts"
		}
		if !safePkgRe.MatchString(pkg) {
			return false, fmt.Sprintf("blocked non-allowlisted homebrew package: %q", pkg)
		}
		cmdName = "brew"
		args = []string{"upgrade", pkg}
	default:
		return false, fmt.Sprintf("ecosystem %q is not allowlisted for automated execution", ecosystem)
	}

	display := cmdName + " " + strings.Join(args, " ")
	if dryRun {
		return true, "[DRY-RUN] Would execute: " + display
	}

	fmt.Printf("  -> Running: %s\n", display)
	rc, out, errOut := runCmd(3*time.Minute, cmdName, args...)
	combined := strings.TrimSpace(out + "\n" + errOut)
	if len(combined) > 1500 {
		combined = combined[:1500]
	}
	if rc != 0 {
		return false, fmt.Sprintf("exit %d: %s", rc, combined)
	}
	return true, combined
}

func runLocalRemediation(rems []RemediationAction, autoApprove bool, dryRun bool) {
	var applicable []RemediationAction
	for _, r := range rems {
		if r.AutoApplicable && r.Package != nil && (r.Ecosystem == "winget" || r.Ecosystem == "homebrew") {
			applicable = append(applicable, r)
		}
	}
	if len(applicable) == 0 {
		fmt.Println("\n[Remediation] No auto-applicable package updates pending.")
		return
	}

	fmt.Printf("\n[Remediation] %d safe software update(s) available:\n", len(applicable))
	reader := bufio.NewReader(os.Stdin)
	approveAll := autoApprove

	for _, action := range applicable {
		pkg := *action.Package
		doRun := approveAll
		if !approveAll {
			fmt.Printf("  Apply '%s' (%s)? [y=yes / n=skip / a=all]: ", action.Title, action.DisplayCommand)
			ans, _ := reader.ReadString('\n')
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans == "a" {
				approveAll = true
				doRun = true
			} else if ans == "y" || ans == "yes" {
				doRun = true
			}
		}
		if !doRun {
			fmt.Printf("  [SKIP] %s\n", pkg)
			continue
		}
		ok, out := executeAllowedPackagePatch(action.Ecosystem, pkg, dryRun)
		if ok {
			fmt.Printf("  [OK] %s\n", pkg)
		} else {
			fmt.Printf("  [FAIL] %s -> %s\n", pkg, out)
		}
	}
}

func syncApprovedJobs(baseURL, hostname string, dryRun bool) error {
	endpoint := fmt.Sprintf("%s/api/sentinel/jobs/%s", strings.TrimRight(baseURL, "/"), strings.ToLower(hostname))
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(endpoint)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var jobs []PatchJob
	if err := json.Unmarshal(body, &jobs); err != nil {
		return err
	}
	if len(jobs) == 0 {
		fmt.Println("[Sync] No pending dashboard-approved patch jobs for this host.")
		return nil
	}

	fmt.Printf("[Sync] Executing %d dashboard-approved patch job(s)...\n", len(jobs))
	for _, job := range jobs {
		ok, output := executeAllowedPackagePatch(job.Ecosystem, job.Package, dryRun)
		status := "applied"
		if !ok {
			status = "failed"
		}
		fmt.Printf("  [%s] %s (%s)\n", strings.ToUpper(status), job.Package, job.JobID)
		if dryRun {
			continue
		}
		resPayload, _ := json.Marshal(map[string]any{
			"success": ok,
			"output":  output,
		})
		resURL := fmt.Sprintf("%s/api/sentinel/jobs/%s/result", strings.TrimRight(baseURL, "/"), job.JobID)
		rResp, rErr := client.Post(resURL, "application/json", bytes.NewReader(resPayload))
		if rErr == nil {
			_ = rResp.Body.Close()
		}
	}
	return nil
}

func main() {
	pushURL := flag.String("push", "", "Push scan report to JN Nexus AI URL (e.g. http://192.168.1.183:8000)")
	outFile := flag.String("out", "", "Save JSON report to path (default: jn-sentinel-report-<hostname>.json)")
	remediate := flag.Bool("remediate", false, "Prompt to apply safe local software patches (winget/homebrew)")
	autoApprove := flag.Bool("auto-approve-packages", false, "Auto-approve allowlisted winget/homebrew package upgrades when -remediate is set")
	syncJobs := flag.Bool("sync-jobs", false, "Pull and execute dashboard-approved patch jobs from JN Nexus AI")
	dryRun := flag.Bool("dry-run", false, "Preview remediation commands without executing")
	pauseOnExit := flag.Bool("pause", false, "Wait for Enter before exiting (auto-enabled on Windows double-click)")
	flag.Parse()

	if *pushURL == "" {
		*pushURL = loadDefaultPushURL()
	}
	shouldPause := *pauseOnExit || (runtime.GOOS == "windows" && flag.NFlag() == 0)

	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "unknown-host"
	}

	fmt.Printf("[JN Sentinel Go Agent] Scanning %s (%s/%s)...\n", hostname, runtime.GOOS, runtime.GOARCH)

	findings := make([]Finding, 0)
	rems := make([]RemediationAction, 0)
	osPkgs := 0

	switch runtime.GOOS {
	case "darwin":
		f, r, n := scanMacOS(hostname)
		findings = append(findings, f...)
		rems = append(rems, r...)
		osPkgs = n
	case "windows":
		f, r, n := scanWindows(hostname)
		findings = append(findings, f...)
		rems = append(rems, r...)
		osPkgs = n
	}
	findings = append(findings, scanListeningPorts(hostname)...)

	report := HostScanReport{
		Host: HostProfile{
			Hostname:      hostname,
			OSName:        osDisplayName(),
			OSRelease:     runtime.GOOS,
			OSVersion:     runtime.Version(),
			Architecture:  runtime.GOARCH,
			PythonVersion: "go-native-" + runtime.Version(),
			LocalIP:       getLocalIP(),
		},
		ScannedAt:             time.Now().UTC().Format(time.RFC3339),
		CheckedPythonPackages: 0,
		CheckedOSPackages:     osPkgs,
		CVELookupEnabled:      false,
		Findings:              findings,
		Remediations:          rems,
	}

	payload, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] JSON marshal failed: %v\n", err)
		os.Exit(1)
	}

	targetOut := *outFile
	if targetOut == "" {
		targetOut = fmt.Sprintf("jn-sentinel-report-%s.json", hostname)
	}
	if err := os.WriteFile(targetOut, append(payload, '\n'), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Failed writing report: %v\n", err)
		os.Exit(1)
	}

	absOut, _ := filepath.Abs(targetOut)
	fmt.Printf("Summary: %d finding(s), %d remediation action(s).\n", len(findings), len(rems))
	for _, f := range findings {
		fmt.Printf("  [%s] %s\n", strings.ToUpper(f.Severity), f.Title)
	}
	fmt.Printf("Saved report: %s\n", absOut)

	if *pushURL != "" {
		if err := pushToNexus(*pushURL, payload); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Failed to push report: %v\n", err)
			if !shouldPause && !*remediate && !*syncJobs {
				os.Exit(1)
			}
		}
	}

	if *remediate {
		runLocalRemediation(rems, *autoApprove, *dryRun)
	}

	if *syncJobs {
		if *pushURL == "" {
			fmt.Fprintln(os.Stderr, "[ERROR] -sync-jobs requires -push URL or jn-nexus-url.txt.")
		} else if err := syncApprovedJobs(*pushURL, hostname, *dryRun); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Failed syncing approved jobs: %v\n", err)
		}
	}

	if shouldPause {
		fmt.Print("\nPress Enter to close...")
		_, _ = bufio.NewReader(os.Stdin).ReadBytes('\n')
	}
}
