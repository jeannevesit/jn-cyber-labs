// JN Rescue AI — 100% Standalone Portable Windows Diagnostic, Remediation & AI Assistant.
// Compiles into a single zero-dependency .exe with an embedded dark Web UI (http://127.0.0.1:8787).
// No Mac, no Python, and no installation required on the target Windows PC.
package main

import (
	"bytes"
	"context"
	_ "embed"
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
	"sync"
	"time"
)

//go:embed ui.html
var embeddedUI string

type Finding struct {
	ID             string `json:"id"`
	Category       string `json:"category"`
	Severity       string `json:"severity"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	Recommendation string `json:"recommendation"`
}

type StartupItem struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	Command  string `json:"command"`
}

type ProcessItem struct {
	Name   string  `json:"name"`
	PID    int     `json:"pid"`
	MemMB  float64 `json:"mem_mb"`
	CPUSec float64 `json:"cpu_sec"`
}

type OutdatedApp struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Current string `json:"current"`
	Latest  string `json:"latest"`
}

type RemediationAction struct {
	ID            string `json:"id"`
	Category      string `json:"category"`
	Title         string `json:"title"`
	Description   string `json:"description"`
	Kind          string `json:"kind"` // defender-update | defender-quick-scan | winget-upgrade | enable-firewall | disable-smbv1 | sfc-verify
	Target        string `json:"target,omitempty"`
	RequiresAdmin bool   `json:"requires_admin"`
}

type TriageReport struct {
	Hostname         string              `json:"hostname"`
	OS               string              `json:"os"`
	Arch             string              `json:"arch"`
	IsAdmin          bool                `json:"is_admin"`
	ScannedAt        string              `json:"scanned_at"`
	DefenderRealtime *bool               `json:"defender_realtime"`
	LocalLLMDetected string              `json:"local_llm_detected"`
	Findings         []Finding           `json:"findings"`
	StartupItems     []StartupItem       `json:"startup_items"`
	TopProcesses     []ProcessItem       `json:"top_processes"`
	OutdatedApps     []OutdatedApp       `json:"outdated_apps"`
	Remediations     []RemediationAction `json:"remediations"`
}

type ActionResult struct {
	ActionID  string `json:"action_id"`
	Title     string `json:"title"`
	Success   bool   `json:"success"`
	Output    string `json:"output"`
	Timestamp string `json:"timestamp"`
}

var (
	safeWingetIDRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._+-]*\.[A-Za-z0-9._+-]+$`)
	numericVersionRe = regexp.MustCompile(`^\d+(\.\d+)+$`)

	stateMu        sync.RWMutex
	latestReport   *TriageReport
	allowedActions = map[string]RemediationAction{}
	auditHistory   []ActionResult
)

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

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
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else {
			rc = -1
		}
	}
	return rc, strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String())
}

func findPowerShell() string {
	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return p
	}
	if p, err := exec.LookPath("powershell"); err == nil {
		return p
	}
	if p, err := exec.LookPath("pwsh"); err == nil {
		return p
	}
	return "powershell"
}

func isWindowsAdmin(ps string) bool {
	if runtime.GOOS != "windows" {
		return os.Geteuid() == 0
	}
	rc, out, _ := runCmd(8*time.Second, ps, "-NoProfile", "-Command",
		"([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)")
	return rc == 0 && strings.EqualFold(out, "true")
}

func detectLocalLLM() string {
	client := &http.Client{Timeout: 700 * time.Millisecond}
	endpoints := []struct {
		label string
		url   string
	}{
		{"llama.cpp (localhost:8081)", "http://127.0.0.1:8081/v1/models"},
		{"Ollama (localhost:11434)", "http://127.0.0.1:11434/api/tags"},
		{"LM Studio (localhost:1234)", "http://127.0.0.1:1234/v1/models"},
	}
	for _, ep := range endpoints {
		resp, err := client.Get(ep.url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 400 {
				return ep.label
			}
		}
	}
	return ""
}

func runFullWindowsTriage() *TriageReport {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "WINDOWS-PC"
	}
	ps := findPowerShell()
	admin := isWindowsAdmin(ps)

	rep := &TriageReport{
		Hostname:         hostname,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		IsAdmin:          admin,
		ScannedAt:        time.Now().UTC().Format(time.RFC3339),
		LocalLLMDetected: detectLocalLLM(),
		Findings:         []Finding{},
		StartupItems:     []StartupItem{},
		TopProcesses:     []ProcessItem{},
		OutdatedApps:     []OutdatedApp{},
		Remediations:     []RemediationAction{},
	}

	// Always offer safe Microsoft Defender & system health actions on Windows
	if runtime.GOOS == "windows" {
		rep.Remediations = append(rep.Remediations,
			RemediationAction{
				ID:          "defender-update",
				Category:    "Antivirus",
				Title:       "Update Microsoft Defender Virus Definitions",
				Description: "Downloads the latest official Microsoft Defender malware signatures.",
				Kind:        "defender-update",
			},
			RemediationAction{
				ID:          "defender-quick-scan",
				Category:    "Antivirus",
				Title:       "Run Microsoft Defender Quick Malware Scan",
				Description: "Scans memory, startup locations, and common malware folders using built-in Windows Defender.",
				Kind:        "defender-quick-scan",
			},
			RemediationAction{
				ID:            "sfc-verify",
				Category:      "System Integrity",
				Title:         "Verify Windows System File Integrity (sfc /verifyonly)",
				Description:   "Checks protected Windows OS files for corruption or tampering (read-only verification).",
				Kind:          "sfc-verify",
				RequiresAdmin: true,
			},
		)

		// 1. Windows Firewall Profiles
		if rc, out, _ := runCmd(10*time.Second, ps, "-NoProfile", "-Command",
			"Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json"); rc == 0 && out != "" {
			var profiles []map[string]any
			if strings.HasPrefix(out, "{") {
				var one map[string]any
				if json.Unmarshal([]byte(out), &one) == nil {
					profiles = []map[string]any{one}
				}
			} else {
				_ = json.Unmarshal([]byte(out), &profiles)
			}
			disabledCount := 0
			for _, p := range profiles {
				enabled, _ := p["Enabled"].(bool)
				if !enabled {
					disabledCount++
					pname := fmt.Sprint(p["Name"])
					rep.Findings = append(rep.Findings, Finding{
						ID:             "fw-" + strings.ToLower(pname),
						Category:       "Firewall",
						Severity:       "high",
						Title:          fmt.Sprintf("Windows Firewall profile '%s' is disabled", pname),
						Description:    "Disabling Windows Firewall exposes local network services to lateral attacks.",
						Recommendation: "Enable all Windows Firewall profiles unless managed by a dedicated third-party firewall.",
					})
				}
			}
			if disabledCount > 0 {
				rep.Remediations = append(rep.Remediations, RemediationAction{
					ID:            "enable-firewall",
					Category:      "Firewall",
					Title:         "Enable All Windows Firewall Profiles (Domain/Private/Public)",
					Description:   "Re-enables built-in Windows Defender Firewall profiles.",
					Kind:          "enable-firewall",
					RequiresAdmin: true,
				})
			}
		}

		// 2. Microsoft Defender Status
		if rc, out, _ := runCmd(10*time.Second, ps, "-NoProfile", "-Command",
			"Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json"); rc == 0 && out != "" {
			var st map[string]any
			if json.Unmarshal([]byte(out), &st) == nil {
				if rtp, ok := st["RealTimeProtectionEnabled"].(bool); ok {
					rep.DefenderRealtime = &rtp
					if !rtp {
						rep.Findings = append(rep.Findings, Finding{
							ID:             "defender-rtp-off",
							Category:       "Antivirus",
							Severity:       "critical",
							Title:          "Microsoft Defender Real-Time Protection is OFF",
							Description:    "Real-time protection is disabled (check whether another active antivirus like Malwarebytes took over, or if malware disabled Defender).",
							Recommendation: "Verify an active antivirus is protecting the PC or re-enable Microsoft Defender Real-Time Protection.",
						})
					}
				}
				if age, ok := st["AntivirusSignatureAge"].(float64); ok && age > 7 {
					rep.Findings = append(rep.Findings, Finding{
						ID:             "defender-sig-stale",
						Category:       "Antivirus",
						Severity:       "medium",
						Title:          fmt.Sprintf("Defender malware signatures are %.0f days old", age),
						Description:    "Outdated antivirus definitions miss recently discovered malware families.",
						Recommendation: "Run 'Update Microsoft Defender Virus Definitions' in the Remediation tab.",
					})
				}
			}
		}

		// 3. SMBv1 Legacy Protocol
		if rc, out, _ := runCmd(8*time.Second, ps, "-NoProfile", "-Command",
			"(Get-SmbServerConfiguration).EnableSMB1Protocol"); rc == 0 && strings.EqualFold(out, "true") {
			rep.Findings = append(rep.Findings, Finding{
				ID:             "smbv1-enabled",
				Category:       "Network",
				Severity:       "critical",
				Title:          "Legacy SMBv1 protocol is enabled",
				Description:    "SMBv1 is deprecated and exposed to severe wormable vulnerabilities.",
				Recommendation: "Disable SMBv1 immediately (Admin).",
			})
			rep.Remediations = append(rep.Remediations, RemediationAction{
				ID:            "disable-smbv1",
				Category:      "Network",
				Title:         "Disable Legacy SMBv1 Protocol",
				Description:   "Disables SMBv1 via Set-SmbServerConfiguration.",
				Kind:          "disable-smbv1",
				RequiresAdmin: true,
			})
		}

		// 4. Startup / Persistence Inspection (Malware & Bloatware Triage)
		startupScript := `$items = @();
foreach ($path in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')) {
  if (Test-Path $path) {
    $props = Get-ItemProperty $path
    foreach ($p in $props.PSObject.Properties) {
      if ($p.Name -notlike 'PS*') {
        $items += [PSCustomObject]@{ location=$path; name=$p.Name; command=[string]$p.Value }
      }
    }
  }
}
$items | ConvertTo-Json`
		if rc, out, _ := runCmd(10*time.Second, ps, "-NoProfile", "-Command", startupScript); rc == 0 && out != "" {
			var raw []StartupItem
			if strings.HasPrefix(out, "{") {
				var one StartupItem
				if json.Unmarshal([]byte(out), &one) == nil {
					raw = []StartupItem{one}
				}
			} else {
				_ = json.Unmarshal([]byte(out), &raw)
			}
			rep.StartupItems = raw
			for _, item := range raw {
				low := strings.ToLower(item.Command)
				if strings.Contains(low, "powershell") || strings.Contains(low, "wscript") || strings.Contains(low, "mshta") || strings.Contains(low, "\\temp\\") {
					rep.Findings = append(rep.Findings, Finding{
						ID:             "startup-" + strings.ToLower(item.Name),
						Category:       "Persistence",
						Severity:       "high",
						Title:          fmt.Sprintf("Suspicious startup entry '%s'", item.Name),
						Description:    fmt.Sprintf("Startup item executes script/temp binary: %s", item.Command),
						Recommendation: "Inspect this startup item carefully; remove via Task Manager -> Startup Apps if unrecognized.",
					})
				}
			}
		}

		// 5. Top Processes by Memory
		procScript := `Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 12 @{N='name';E={$_.ProcessName}},@{N='pid';E={$_.Id}},@{N='mem_mb';E={[math]::Round($_.WorkingSet64/1MB,1)}},@{N='cpu_sec';E={[math]::Round($_.CPU,1)}} | ConvertTo-Json`
		if rc, out, _ := runCmd(10*time.Second, ps, "-NoProfile", "-Command", procScript); rc == 0 && out != "" {
			var procs []ProcessItem
			if strings.HasPrefix(out, "{") {
				var one ProcessItem
				if json.Unmarshal([]byte(out), &one) == nil {
					procs = []ProcessItem{one}
				}
			} else {
				_ = json.Unmarshal([]byte(out), &procs)
			}
			rep.TopProcesses = procs
		}

		// 6. Risky Listening Ports
		risky := map[int]struct{ svc, sev, rec string }{
			21:   {"FTP", "high", "Disable FTP and use SFTP."},
			23:   {"Telnet", "critical", "Disable Telnet immediately."},
			445:  {"SMB", "high", "Ensure Windows Firewall blocks port 445 on Public networks."},
			3306: {"MySQL", "high", "Bind database to 127.0.0.1."},
			3389: {"RDP", "high", "Disable RDP if unused, or restrict behind VPN + NLA."},
			6379: {"Redis", "critical", "Bind Redis to 127.0.0.1 and enable AUTH."},
		}
		if rc, out, _ := runCmd(10*time.Second, "netstat", "-ano", "-p", "TCP"); rc == 0 {
			seen := map[int]bool{}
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
				if meta, ok := risky[port]; ok && (addr == "0.0.0.0" || addr == "[::]") {
					seen[port] = true
					rep.Findings = append(rep.Findings, Finding{
						ID:             fmt.Sprintf("port-%d", port),
						Category:       "Network",
						Severity:       meta.sev,
						Title:          fmt.Sprintf("Service '%s' listening on all interfaces (:%d)", meta.svc, port),
						Description:    fmt.Sprintf("Port %d (%s) is bound to %s.", port, meta.svc, addr),
						Recommendation: meta.rec,
					})
				}
			}
		}

		// 7. Outdated Software via winget (with fixed ID validation!)
		if _, err := exec.LookPath("winget"); err == nil {
			if rc, out, _ := runCmd(25*time.Second, "winget", "upgrade", "--accept-source-agreements"); rc == 0 && out != "" {
				splitRe := regexp.MustCompile(`\s{2,}`)
				seenIDs := map[string]bool{}
				for _, line := range strings.Split(out, "\n") {
					parts := splitRe.Split(strings.TrimSpace(line), -1)
					if len(parts) >= 4 && safeWingetIDRe.MatchString(parts[1]) && !numericVersionRe.MatchString(parts[1]) && !seenIDs[parts[1]] {
						seenIDs[parts[1]] = true
						pkgID := parts[1]
						rep.OutdatedApps = append(rep.OutdatedApps, OutdatedApp{
							ID:      pkgID,
							Name:    parts[0],
							Current: parts[2],
							Latest:  parts[3],
						})
						rep.Findings = append(rep.Findings, Finding{
							ID:             "winget-" + pkgID,
							Category:       "Software",
							Severity:       "low",
							Title:          fmt.Sprintf("Outdated software: %s (%s -> %s)", pkgID, parts[2], parts[3]),
							Description:    fmt.Sprintf("Installed '%s' is behind version %s.", parts[0], parts[3]),
							Recommendation: fmt.Sprintf("Upgrade safely via winget (%s).", pkgID),
						})
						rep.Remediations = append(rep.Remediations, RemediationAction{
							ID:          "winget-" + pkgID,
							Category:    "Software Patch",
							Title:       fmt.Sprintf("Update %s (%s -> %s)", parts[0], parts[2], parts[3]),
							Description: fmt.Sprintf("Runs winget upgrade --id %s --exact --silent", pkgID),
							Kind:        "winget-upgrade",
							Target:      pkgID,
						})
					}
				}
			}
		}
	}

	// Store in server state & allowlist map
	stateMu.Lock()
	latestReport = rep
	allowedActions = map[string]RemediationAction{}
	for _, a := range rep.Remediations {
		allowedActions[a.ID] = a
	}
	stateMu.Unlock()

	saveReportToUSB(rep)
	return rep
}

func saveReportToUSB(rep *TriageReport) {
	reportsDir := filepath.Join(exeDir(), "Reports")
	_ = os.MkdirAll(reportsDir, 0o755)
	jsonBytes, err := json.MarshalIndent(rep, "", "  ")
	if err == nil {
		_ = os.WriteFile(filepath.Join(reportsDir, fmt.Sprintf("JN-Rescue-%s.json", rep.Hostname)), jsonBytes, 0o600)
	}
	md := buildMarkdownReport(rep)
	_ = os.WriteFile(filepath.Join(reportsDir, fmt.Sprintf("JN-Rescue-%s.md", rep.Hostname)), []byte(md), 0o600)
}

func appendAuditLog(res ActionResult) {
	reportsDir := filepath.Join(exeDir(), "Reports")
	_ = os.MkdirAll(reportsDir, 0o755)
	f, err := os.OpenFile(filepath.Join(reportsDir, "audit-log.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	line, _ := json.Marshal(res)
	_, _ = f.Write(append(line, '\n'))
}

func executeAllowlistedAction(action RemediationAction) ActionResult {
	ps := findPowerShell()
	res := ActionResult{
		ActionID:  action.ID,
		Title:     action.Title,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	if runtime.GOOS != "windows" {
		res.Output = "Windows-only remediation action (preview mode on non-Windows OS)."
		return res
	}

	if action.RequiresAdmin && !isWindowsAdmin(ps) {
		res.Success = false
		res.Output = "Administrator privileges required. Close this app and right-click 'Run-As-Admin.bat' -> Run as administrator."
		return res
	}

	var rc int
	var out, errOut string

	switch action.Kind {
	case "defender-update":
		mp := filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe")
		rc, out, errOut = runCmd(2*time.Minute, mp, "-SignatureUpdate")
	case "defender-quick-scan":
		mp := filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe")
		rc, out, errOut = runCmd(10*time.Minute, mp, "-Scan", "-ScanType", "1")
	case "winget-upgrade":
		if !safeWingetIDRe.MatchString(action.Target) || numericVersionRe.MatchString(action.Target) {
			res.Success = false
			res.Output = "Blocked non-allowlisted winget package ID."
			return res
		}
		rc, out, errOut = runCmd(4*time.Minute, "winget", "upgrade", "--id", action.Target, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements")
	case "enable-firewall":
		rc, out, errOut = runCmd(20*time.Second, ps, "-NoProfile", "-Command", "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True")
	case "disable-smbv1":
		rc, out, errOut = runCmd(20*time.Second, ps, "-NoProfile", "-Command", "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force")
	case "sfc-verify":
		rc, out, errOut = runCmd(8*time.Minute, "sfc.exe", "/verifyonly")
	default:
		res.Success = false
		res.Output = "Action kind not in strict allowlist."
		return res
	}

	combined := strings.TrimSpace(out + "\n" + errOut)
	if len(combined) > 3000 {
		combined = combined[:3000]
	}
	res.Success = rc == 0
	if combined == "" {
		if res.Success {
			combined = "Completed successfully (exit code 0)."
		} else {
			combined = fmt.Sprintf("Failed with exit code %d.", rc)
		}
	}
	res.Output = combined

	stateMu.Lock()
	auditHistory = append([]ActionResult{res}, auditHistory...)
	stateMu.Unlock()
	appendAuditLog(res)
	return res
}

func buildMarkdownReport(rep *TriageReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# JN Rescue AI — Windows Diagnostic Report (%s)\n\n", rep.Hostname)
	fmt.Fprintf(&b, "- **Scanned At:** %s\n- **OS / Arch:** %s / %s\n- **Running as Admin:** %v\n- **Total Findings:** %d\n\n",
		rep.ScannedAt, rep.OS, rep.Arch, rep.IsAdmin, len(rep.Findings))
	b.WriteString("## Security & Health Findings\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("_No security issues detected._\n\n")
	} else {
		for i, f := range rep.Findings {
			fmt.Fprintf(&b, "%d. **[%s] %s** (%s) — %s  \n   _Recommendation:_ %s\n",
				i+1, strings.ToUpper(f.Severity), f.Title, f.Category, f.Description, f.Recommendation)
		}
	}
	b.WriteString("\n## Startup Programs\n\n")
	for _, s := range rep.StartupItems {
		fmt.Fprintf(&b, "- **%s** (`%s`): `%s`\n", s.Name, s.Location, s.Command)
	}
	return b.String()
}

func buildSystemContext(rep *TriageReport) string {
	if rep == nil {
		return "No system scan has been run yet on this PC."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s (%s/%s, Admin=%v). Findings (%d):\n", rep.Hostname, rep.OS, rep.Arch, rep.IsAdmin, len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "- [%s] %s (%s): %s\n", strings.ToUpper(f.Severity), f.Title, f.Category, f.Description)
	}
	if len(rep.StartupItems) > 0 {
		fmt.Fprintf(&b, "Startup items (%d): ", len(rep.StartupItems))
		for i, s := range rep.StartupItems {
			if i >= 8 {
				break
			}
			fmt.Fprintf(&b, "%s; ", s.Name)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func askLocalOpenAICompat(baseURL, model, sysCtx, question string) (string, error) {
	payload := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": "You are JN Rescue AI, a helpful Windows IT support, Excel, and defensive cybersecurity assistant running locally from Jean Neves's portable USB toolkit. Give clear, safe, actionable step-by-step answers.\n\nCurrent PC Context:\n" + sysCtx},
			{"role": "user", "content": question},
		},
		"temperature": 0.3,
	}
	body, _ := json.Marshal(payload)
	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Post(baseURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Choices) == 0 {
		return "", fmt.Errorf("unexpected response from local LLM")
	}
	return parsed.Choices[0].Message.Content, nil
}

func askGeminiAPI(apiKey, sysCtx, question string) (string, error) {
	url := "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=" + apiKey
	payload := map[string]any{
		"contents": []map[string]any{
			{
				"parts": []map[string]string{
					{"text": "You are JN Rescue AI, a portable Windows security, IT troubleshooting, and Excel assistant by Jean Neves. Reply clearly in the user's language.\n\nCurrent PC Diagnostic Context:\n" + sysCtx + "\n\nUser Question: " + question},
				},
			},
		},
	}
	body, _ := json.Marshal(payload)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("Gemini HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("empty Gemini response")
	}
	return parsed.Candidates[0].Content.Parts[0].Text, nil
}

func offlineAssistantAnswer(question string, rep *TriageReport) string {
	q := strings.ToLower(question)
	if rep == nil {
		return "Run 'Full Windows Triage Scan' first so I can analyze this PC's real antivirus, firewall, startup entries, processes, and outdated apps. (Tip: You can also connect a local GGUF LLM via llama.cpp/Ollama or enter a Gemini API key in Settings for full general AI help with Excel & troubleshooting!)"
	}

	if strings.Contains(q, "virus") || strings.Contains(q, "malware") || strings.Contains(q, "infected") || strings.Contains(q, "lento") || strings.Contains(q, "slow") {
		var b strings.Builder
		b.WriteString("Offline Malware & Performance Triage Checklist for " + rep.Hostname + ":\n")
		b.WriteString("1. Run 'Update Microsoft Defender Virus Definitions' -> then 'Run Microsoft Defender Quick Malware Scan' in the Remediations tab.\n")
		b.WriteString(fmt.Sprintf("2. Review the %d Startup program(s) in the Startup & Processes tab — disable anything unrecognized in Task Manager -> Startup Apps.\n", len(rep.StartupItems)))
		b.WriteString(fmt.Sprintf("3. Patch the %d outdated app(s) via winget to close known software vulnerabilities.\n", len(rep.OutdatedApps)))
		if !rep.IsAdmin {
			b.WriteString("4. To repair Firewall/SMBv1 or run sfc /verifyonly, relaunch via 'Run-As-Admin.bat'.\n")
		}
		return b.String()
	}

	if strings.Contains(q, "excel") {
		return "For full conversational Excel formula/macro assistance, connect a local offline model (llama-server.exe on port 8081 or Ollama on port 11434) or paste a Gemini API key in the AI Settings bar above (stored in browser memory only, never saved to the USB)."
	}

	critHigh := 0
	for _, f := range rep.Findings {
		if f.Severity == "critical" || f.Severity == "high" {
			critHigh++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Offline Diagnostic Summary for %s:\n", rep.Hostname)
	fmt.Fprintf(&b, "- Total Findings: %d (%d Critical/High)\n- Outdated Software: %d\n- Startup Entries: %d\n- Running as Admin: %v\n\n",
		len(rep.Findings), critHigh, len(rep.OutdatedApps), len(rep.StartupItems), rep.IsAdmin)
	if len(rep.Findings) > 0 {
		b.WriteString("Top Recommended First Steps:\n")
		for i, f := range rep.Findings {
			if i >= 4 {
				break
			}
			fmt.Fprintf(&b, "%d. [%s] %s -> %s\n", i+1, strings.ToUpper(f.Severity), f.Title, f.Recommendation)
		}
	}
	return b.String()
}

func openBrowser(url string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func main() {
	port := flag.Int("port", 8787, "Localhost port for the portable rescue console")
	noBrowser := flag.Bool("no-browser", false, "Do not auto-open the web browser")
	flag.Parse()

	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	url := "http://" + addr

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(embeddedUI))
	})

	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		rep := runFullWindowsTriage()
		writeJSON(w, 200, rep)
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		stateMu.RLock()
		defer stateMu.RUnlock()
		writeJSON(w, 200, map[string]any{
			"report":    latestReport,
			"history":   auditHistory,
			"local_llm": detectLocalLLM(),
		})
	})

	mux.HandleFunc("/api/remediate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		var req struct {
			ActionID string `json:"action_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "Invalid JSON"})
			return
		}
		stateMu.RLock()
		action, ok := allowedActions[req.ActionID]
		stateMu.RUnlock()
		if !ok {
			writeJSON(w, 404, map[string]string{"error": "Action not found in current scan allowlist. Run a scan first."})
			return
		}
		res := executeAllowlistedAction(action)
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/report.md", func(w http.ResponseWriter, r *http.Request) {
		stateMu.RLock()
		rep := latestReport
		stateMu.RUnlock()
		if rep == nil {
			http.Error(w, "Run a scan first.", 404)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="JN-Rescue-%s.md"`, rep.Hostname))
		_, _ = w.Write([]byte(buildMarkdownReport(rep)))
	})

	mux.HandleFunc("/api/chat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		var req struct {
			Question  string `json:"question"`
			Mode      string `json:"mode"` // auto | offline | local_llm | gemini
			GeminiKey string `json:"gemini_key"`
			LocalURL  string `json:"local_url"`
			Model     string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "Invalid request"})
			return
		}

		stateMu.RLock()
		rep := latestReport
		stateMu.RUnlock()
		sysCtx := buildSystemContext(rep)

		if (req.Mode == "gemini" || (req.Mode == "auto" && req.GeminiKey != "")) && req.GeminiKey != "" {
			if ans, err := askGeminiAPI(req.GeminiKey, sysCtx, req.Question); err == nil {
				writeJSON(w, 200, map[string]string{"provider": "Gemini 2.5 Flash (Cloud)", "answer": ans})
				return
			}
		}

		if req.Mode == "local_llm" || req.Mode == "auto" {
			localURL := req.LocalURL
			model := req.Model
			if localURL == "" {
				detected := detectLocalLLM()
				if strings.Contains(detected, "8081") {
					localURL = "http://127.0.0.1:8081/v1/chat/completions"
					if model == "" {
						model = "local-model"
					}
				} else if strings.Contains(detected, "11434") {
					localURL = "http://127.0.0.1:11434/v1/chat/completions"
					if model == "" {
						model = "qwen2.5:3b"
					}
				} else if strings.Contains(detected, "1234") {
					localURL = "http://127.0.0.1:1234/v1/chat/completions"
					if model == "" {
						model = "local-model"
					}
				}
			}
			if localURL != "" {
				if ans, err := askLocalOpenAICompat(localURL, model, sysCtx, req.Question); err == nil {
					writeJSON(w, 200, map[string]string{"provider": "Local Offline LLM", "answer": ans})
					return
				}
			}
		}

		writeJSON(w, 200, map[string]string{
			"provider": "Built-in Offline Analyst (Zero Deps)",
			"answer":   offlineAssistantAnswer(req.Question, rep),
		})
	})

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Could not start on %s: %v\n", addr, err)
		os.Exit(1)
	}

	fmt.Printf("============================================================\n")
	fmt.Printf("  JN RESCUE AI — Portable Windows Security & AI Toolkit\n")
	fmt.Printf("  Console URL: %s\n", url)
	fmt.Printf("  Close this window when finished.\n")
	fmt.Printf("============================================================\n")

	if !*noBrowser {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openBrowser(url)
		}()
	}

	if err := http.Serve(ln, mux); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Server stopped: %v\n", err)
	}
}
