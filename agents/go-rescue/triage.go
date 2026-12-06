package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Finding struct {
	ID             string `json:"id"`
	Category       string `json:"category"`
	Severity       string `json:"severity"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	Recommendation string `json:"recommendation"`
	FixActionID    string `json:"fix_action_id,omitempty"`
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

type LanDevice struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	Type string `json:"type"`
}

type OpenPortInfo struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Service string `json:"service"`
	Risk    string `json:"risk"`
	Advice  string `json:"advice"`
}

type NetworkAudit struct {
	LocalIP       string         `json:"local_ip"`
	Gateway       string         `json:"gateway"`
	NetworkType   string         `json:"network_type"`
	LanDevices    []LanDevice    `json:"lan_devices"`
	ListeningRisk []OpenPortInfo `json:"listening_risk"`
	GatewayAlerts []string       `json:"gateway_alerts"`
}

type CleanupEstimate struct {
	UserTempMB float64 `json:"user_temp_mb"`
	WinTempMB  float64 `json:"win_temp_mb"`
	TotalMB    float64 `json:"total_mb"`
}

type RemediationAction struct {
	ID            string `json:"id"`
	Category      string `json:"category"` // Cleanup | Antivirus & OS | Network | Software Patch
	Title         string `json:"title"`
	Description   string `json:"description"`
	Kind          string `json:"kind"`
	Target        string `json:"target,omitempty"`
	RequiresAdmin bool   `json:"requires_admin"`
}

type TriageReport struct {
	Hostname         string              `json:"hostname"`
	OS               string              `json:"os"`
	Arch             string              `json:"arch"`
	IsAdmin          bool                `json:"is_admin"`
	HealthScore      int                 `json:"health_score"`
	ScannedAt        string              `json:"scanned_at"`
	LocalLLMDetected string              `json:"local_llm_detected"`
	InternetOnline   bool                `json:"internet_online"`
	Cleanup          CleanupEstimate     `json:"cleanup"`
	Network          NetworkAudit        `json:"network"`
	Findings         []Finding           `json:"findings"`
	StartupItems     []StartupItem       `json:"startup_items"`
	TopProcesses     []ProcessItem       `json:"top_processes"`
	OutdatedApps     []OutdatedApp       `json:"outdated_apps"`
	Remediations     []RemediationAction `json:"remediations"`
}

type ActionResult struct {
	ActionID     string `json:"action_id"`
	Title        string `json:"title"`
	Success      bool   `json:"success"`
	Output       string `json:"output"`
	ErrorHint    string `json:"error_hint,omitempty"`
	Timestamp    string `json:"timestamp"`
}

var (
	safeWingetIDRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._+-]*\.[A-Za-z0-9._+-]+$`)
	safePkgRe        = regexp.MustCompile(`^[A-Za-z0-9._@+-]+$`)
	numericVersionRe = regexp.MustCompile(`^\d+(\.\d+)+$`)
	lsofListenRe     = regexp.MustCompile(`([*\[\]0-9a-fA-F.:]+):(\d+)\s+\(LISTEN\)`)
	arpLineRe        = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:-]{11,17})\s+(\w+)`)
	macArpRe         = regexp.MustCompile(`\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]+)`)
)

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
	for _, cand := range []string{"powershell.exe", "powershell", "pwsh"} {
		if p, err := exec.LookPath(cand); err == nil {
			return p
		}
	}
	return "powershell"
}

func isElevated() bool {
	if runtime.GOOS != "windows" {
		return os.Geteuid() == 0
	}
	ps := findPowerShell()
	rc, out, _ := runCmd(8*time.Second, ps, "-NoProfile", "-Command",
		"([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)")
	return rc == 0 && strings.EqualFold(out, "true")
}

// relaunchElevatedOnWindows triggers the official Windows UAC prompt once so all admin fixes work seamlessly.
func relaunchElevatedOnWindows(port int, noBrowser bool, cloudURL, cloudTok string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	ps := findPowerShell()
	argList := fmt.Sprintf("-port %d -elevated-attempt", port)
	if noBrowser {
		argList += " -no-browser"
	}
	if cloudURL != "" && cloudTok != "" {
		safeURL := strings.ReplaceAll(cloudURL, "'", "")
		safeTok := strings.ReplaceAll(cloudTok, "'", "")
		argList += fmt.Sprintf(" -cloud-url %s -cloud-token %s", safeURL, safeTok)
	}
	psCmd := fmt.Sprintf("Start-Process -FilePath '%s' -ArgumentList '%s' -Verb RunAs", strings.ReplaceAll(exe, "'", "''"), argList)
	rc, _, _ := runCmd(15*time.Second, ps, "-NoProfile", "-Command", psCmd)
	return rc == 0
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

func checkInternetOnline() bool {
	conn, err := net.DialTimeout("tcp", "1.1.1.1:443", 1200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func dirSizeMB(dir string) float64 {
	var total int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	for i, entry := range entries {
		if i > 1500 {
			break
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if !info.IsDir() {
			total += info.Size()
		}
	}
	return float64(int((float64(total)/(1024*1024))*10)) / 10
}

func estimateCleanup() CleanupEstimate {
	userMB := dirSizeMB(os.TempDir())
	winMB := 0.0
	if runtime.GOOS == "windows" {
		winMB = dirSizeMB(`C:\Windows\Temp`)
	}
	total := float64(int((userMB+winMB)*10)) / 10
	return CleanupEstimate{UserTempMB: userMB, WinTempMB: winMB, TotalMB: total}
}

func cleanDirectorySafe(dir string) (int, float64) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0
	}
	removed := 0
	var bytesFreed int64
	for _, entry := range entries {
		full := filepath.Join(dir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}
		size := info.Size()
		if err := os.RemoveAll(full); err == nil {
			removed++
			bytesFreed += size
		}
	}
	return removed, float64(int((float64(bytesFreed)/(1024*1024))*10)) / 10
}

func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsPrivate()
}

func runHomeNetworkAudit(hostname string) (NetworkAudit, []Finding, []RemediationAction) {
	audit := NetworkAudit{
		LocalIP:       getLocalIP(),
		LanDevices:    []LanDevice{},
		ListeningRisk: []OpenPortInfo{},
		GatewayAlerts: []string{},
	}
	var findings []Finding
	var rems []RemediationAction

	risky := map[int]struct{ svc, sev, advice string }{
		21:   {"FTP", "high", "Disable unencrypted FTP and migrate to SFTP."},
		23:   {"Telnet", "critical", "Disable Telnet immediately — credentials travel in plaintext."},
		445:  {"SMB File Sharing", "high", "Block inbound port 445 on Public networks to prevent ransomware lateral spread."},
		3306: {"MySQL", "high", "Bind MySQL strictly to 127.0.0.1."},
		3389: {"Remote Desktop (RDP)", "high", "Disable RDP if unused or require VPN + Network Level Authentication."},
		5432: {"PostgreSQL", "high", "Bind PostgreSQL strictly to localhost."},
		5900: {"VNC", "high", "Disable open VNC or tunnel over SSH/VPN."},
		6379: {"Redis", "critical", "Bind Redis to 127.0.0.1 and require AUTH."},
	}

	if runtime.GOOS == "windows" {
		ps := findPowerShell()
		// Default gateway
		if rc, out, _ := runCmd(8*time.Second, ps, "-NoProfile", "-Command",
			"(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop"); rc == 0 {
			audit.Gateway = strings.TrimSpace(out)
		}
		// Network profile category (Public vs Private)
		if rc, out, _ := runCmd(8*time.Second, ps, "-NoProfile", "-Command",
			"(Get-NetConnectionProfile | Select-Object -First 1).NetworkCategory"); rc == 0 && out != "" {
			audit.NetworkType = strings.TrimSpace(out)
		}
		// Passive ARP cache
		if rc, out, _ := runCmd(8*time.Second, "arp", "-a"); rc == 0 {
			seen := map[string]bool{}
			for _, line := range strings.Split(out, "\n") {
				m := arpLineRe.FindStringSubmatch(line)
				if len(m) == 4 && isPrivateIP(m[1]) && !seen[m[1]] && strings.ToLower(m[3]) == "dynamic" {
					seen[m[1]] = true
					audit.LanDevices = append(audit.LanDevices, LanDevice{IP: m[1], MAC: m[2], Type: m[3]})
				}
			}
		}
		// Local listening TCP sockets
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
					audit.ListeningRisk = append(audit.ListeningRisk, OpenPortInfo{
						Address: addr, Port: port, Service: meta.svc, Risk: meta.sev, Advice: meta.advice,
					})
					fixID := ""
					if port == 445 {
						fixID = "block-smb-public"
						rems = append(rems, RemediationAction{
							ID:            "block-smb-public",
							Category:      "Network",
							Title:         "Block Inbound SMB (Port 445) on Public Networks",
							Description:   "Creates a Windows Firewall inbound block rule for TCP 445 on Public Wi-Fi/networks.",
							Kind:          "block-smb-public",
							RequiresAdmin: true,
						})
					}
					findings = append(findings, Finding{
						ID:             fmt.Sprintf("port-%d", port),
						Category:       "Network",
						Severity:       meta.sev,
						Title:          fmt.Sprintf("Port %d (%s) open on all network interfaces", port, meta.svc),
						Description:    fmt.Sprintf("Host %s accepts connections on %s:%d, which can be an attack vector on shared or home networks.", hostname, addr, port),
						Recommendation: meta.advice,
						FixActionID:    fixID,
					})
				}
			}
		}
	} else {
		// macOS / Linux gateway & passive ARP
		if rc, out, _ := runCmd(5*time.Second, "sh", "-c", "route -n get default 2>/dev/null | awk '/gateway:/{print $2}'"); rc == 0 {
			audit.Gateway = strings.TrimSpace(out)
		}
		audit.NetworkType = "macOS / POSIX"
		if rc, out, _ := runCmd(6*time.Second, "arp", "-a"); rc == 0 {
			seen := map[string]bool{}
			for _, line := range strings.Split(out, "\n") {
				m := macArpRe.FindStringSubmatch(line)
				if len(m) == 3 && isPrivateIP(m[1]) && !seen[m[1]] && m[2] != "(incomplete)" {
					seen[m[1]] = true
					audit.LanDevices = append(audit.LanDevices, LanDevice{IP: m[1], MAC: m[2], Type: "LAN"})
				}
			}
		}
		if rc, out, _ := runCmd(8*time.Second, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN"); rc == 0 {
			seen := map[int]bool{}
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
				if meta, ok := risky[port]; ok && (addr == "*" || addr == "0.0.0.0" || addr == "[::]" || addr == "::") {
					seen[port] = true
					audit.ListeningRisk = append(audit.ListeningRisk, OpenPortInfo{
						Address: addr, Port: port, Service: meta.svc, Risk: meta.sev, Advice: meta.advice,
					})
					findings = append(findings, Finding{
						ID:             fmt.Sprintf("port-%d", port),
						Category:       "Network",
						Severity:       meta.sev,
						Title:          fmt.Sprintf("Port %d (%s) open on all interfaces", port, meta.svc),
						Description:    fmt.Sprintf("Host %s exposes %s:%d locally.", hostname, addr, port),
						Recommendation: meta.advice,
					})
				}
			}
		}
	}

	// Strictly check user's own private home gateway (RFC-1918 only!) for insecure Telnet (23)
	if audit.Gateway != "" && isPrivateIP(audit.Gateway) {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(audit.Gateway, "23"), 500*time.Millisecond); err == nil {
			_ = c.Close()
			msg := fmt.Sprintf("Home router (%s) has Telnet (port 23) open — disable Telnet in router admin settings!", audit.Gateway)
			audit.GatewayAlerts = append(audit.GatewayAlerts, msg)
			findings = append(findings, Finding{
				ID:             "router-telnet-23",
				Category:       "Network",
				Severity:       "critical",
				Title:          fmt.Sprintf("Home Router (%s) exposes unencrypted Telnet (port 23)", audit.Gateway),
				Description:    "Telnet transmits router passwords in plaintext and is a common home-network attack vector.",
				Recommendation: "Log into your router admin page and disable Telnet / remote WAN management.",
			})
		}
	}

	return audit, findings, rems
}

func computeHealthScore(findings []Finding) int {
	score := 100
	for _, f := range findings {
		switch f.Severity {
		case "critical":
			score -= 22
		case "high":
			score -= 12
		case "medium":
			score -= 6
		case "low":
			score -= 2
		}
	}
	if score < 10 {
		return 10
	}
	return score
}

func runFullTriage() *TriageReport {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "WORKSTATION"
	}
	admin := isElevated()
	cleanup := estimateCleanup()
	netAudit, netFindings, netRems := runHomeNetworkAudit(hostname)

	rep := &TriageReport{
		Hostname:         hostname,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		IsAdmin:          admin,
		ScannedAt:        time.Now().UTC().Format(time.RFC3339),
		LocalLLMDetected: detectLocalLLM(),
		InternetOnline:   checkInternetOnline(),
		Cleanup:          cleanup,
		Network:          netAudit,
		Findings:         append([]Finding{}, netFindings...),
		StartupItems:     []StartupItem{},
		TopProcesses:     []ProcessItem{},
		OutdatedApps:     []OutdatedApp{},
		Remediations:     []RemediationAction{},
	}

	// Universal safe CCleaner-style cleanups
	rep.Remediations = append(rep.Remediations,
		RemediationAction{
			ID:          "clean-user-temp",
			Category:    "Cleanup",
			Title:       fmt.Sprintf("Clean User Temp Junk (%.1f MB recoverable)", cleanup.UserTempMB),
			Description: "Safely removes temporary junk files from %TEMP% / temp directory without touching personal documents.",
			Kind:        "clean-user-temp",
		},
		RemediationAction{
			ID:          "flush-dns",
			Category:    "Cleanup",
			Title:       "Flush DNS Resolver Cache",
			Description: "Clears stale or poisoned local DNS entries to fix slow browsing and network glitches.",
			Kind:        "flush-dns",
		},
	)

	if runtime.GOOS == "windows" {
		ps := findPowerShell()
		rep.Remediations = append(rep.Remediations,
			RemediationAction{
				ID:            "clean-win-temp",
				Category:      "Cleanup",
				Title:         fmt.Sprintf("Clean Windows System Temp (%.1f MB)", cleanup.WinTempMB),
				Description:   "Removes temporary files from C:\\Windows\\Temp.",
				Kind:          "clean-win-temp",
				RequiresAdmin: true,
			},
			RemediationAction{
				ID:          "empty-recycle-bin",
				Category:    "Cleanup",
				Title:       "Empty Windows Recycle Bin",
				Description: "Frees disk space by emptying deleted items in the Recycle Bin.",
				Kind:        "empty-recycle-bin",
			},
			RemediationAction{
				ID:          "defender-update",
				Category:    "Antivirus & OS",
				Title:       "Update Microsoft Defender Virus Signatures",
				Description: "Downloads latest official malware definitions (requires Defender active or Periodic Scanning).",
				Kind:        "defender-update",
			},
			RemediationAction{
				ID:          "defender-quick-scan",
				Category:    "Antivirus & OS",
				Title:       "Run Microsoft Defender Quick Malware Scan",
				Description: "Scans memory, startup paths, and common malware locations via built-in Defender.",
				Kind:        "defender-quick-scan",
			},
			RemediationAction{
				ID:            "sfc-verify",
				Category:      "Antivirus & OS",
				Title:         "Verify Windows System Files (sfc /verifyonly)",
				Description:   "Checks protected Windows OS files for corruption or tampering (read-only).",
				Kind:          "sfc-verify",
				RequiresAdmin: true,
			},
			RemediationAction{
				ID:            "dism-sfc-repair",
				Category:      "Antivirus & OS",
				Title:         "Repair Corrupted Windows System Files (DISM + SFC /scannow)",
				Description:   "Runs Microsoft DISM /RestoreHealth followed by SFC /scannow to repair corrupted OS system files (takes 3–10 min).",
				Kind:          "dism-sfc-repair",
				RequiresAdmin: true,
			},
		)

		// Safe Windows Registry Orphan Audit (Startup, App Paths, MUI Cache — dead .exe paths only)
		orphanCount, orphanSamples := countWindowsRegistryOrphans(ps)
		regTitle := "Clean Orphaned Windows Registry Entries (Auto .reg Backup)"
		if orphanCount > 0 {
			regTitle = fmt.Sprintf("Clean Orphaned Windows Registry Entries (%d found · Auto .reg Backup)", orphanCount)
			sampleSummary := strings.Join(orphanSamples, "; ")
			rep.Findings = append(rep.Findings, Finding{
				ID:             "win-reg-orphans",
				Category:       "Registry",
				Severity:       "low",
				Title:          fmt.Sprintf("%d orphaned Windows Registry entries detected", orphanCount),
				Description:    fmt.Sprintf("Leftover Startup, App Paths, or MUI Cache entries point to deleted executables (%s).", sampleSummary),
				Recommendation: "Use 'Clean Orphaned Windows Registry Entries' (automatically creates a .reg backup in Reports\\ before removing dead entries).",
				FixActionID:    "clean-registry-orphans",
			})
		}
		rep.Remediations = append(rep.Remediations, RemediationAction{
			ID:          "clean-registry-orphans",
			Category:    "Cleanup",
			Title:       regTitle,
			Description: "Safely removes only verified dead Startup / App Paths / MUI Cache references pointing to missing .exe files, after exporting a native .reg backup to Reports\\.",
			Kind:        "clean-registry-orphans",
		})
		rep.Remediations = append(rep.Remediations, netRems...)

		// 1. Firewall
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
			disabled := 0
			for _, p := range profiles {
				enabled, _ := p["Enabled"].(bool)
				if !enabled {
					disabled++
					pname := fmt.Sprint(p["Name"])
					rep.Findings = append(rep.Findings, Finding{
						ID:             "fw-" + strings.ToLower(pname),
						Category:       "Firewall",
						Severity:       "high",
						Title:          fmt.Sprintf("Windows Firewall profile '%s' is OFF", pname),
						Description:    "Network traffic to this PC is not filtered by Windows Firewall on this profile.",
						Recommendation: "Enable all Windows Firewall profiles.",
						FixActionID:    "enable-firewall",
					})
				}
			}
			if disabled > 0 {
				rep.Remediations = append(rep.Remediations, RemediationAction{
					ID:            "enable-firewall",
					Category:      "Antivirus & OS",
					Title:         "Enable All Windows Firewall Profiles (Domain/Private/Public)",
					Description:   "Re-enables Microsoft Defender Firewall across all profiles.",
					Kind:          "enable-firewall",
					RequiresAdmin: true,
				})
			}
		}

		// 2. Defender
		if rc, out, _ := runCmd(10*time.Second, ps, "-NoProfile", "-Command",
			"Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json"); rc == 0 && out != "" {
			var st map[string]any
			if json.Unmarshal([]byte(out), &st) == nil {
				if rtp, ok := st["RealTimeProtectionEnabled"].(bool); ok && !rtp {
					rep.Findings = append(rep.Findings, Finding{
						ID:             "defender-rtp-off",
						Category:       "Antivirus",
						Severity:       "critical",
						Title:          "Microsoft Defender Real-Time Protection is OFF",
						Description:    "Defender is inactive (either Malwarebytes/another AV is managing protection, or malware disabled Defender).",
						Recommendation: "Confirm your third-party AV is active or re-enable Defender Real-Time Protection.",
						FixActionID:    "defender-quick-scan",
					})
				}
			}
		}

		// 3. SMBv1
		if rc, out, _ := runCmd(8*time.Second, ps, "-NoProfile", "-Command",
			"(Get-SmbServerConfiguration).EnableSMB1Protocol"); rc == 0 && strings.EqualFold(out, "true") {
			rep.Findings = append(rep.Findings, Finding{
				ID:             "smbv1-enabled",
				Category:       "Network",
				Severity:       "critical",
				Title:          "Legacy SMBv1 protocol is enabled",
				Description:    "SMBv1 is deprecated and exposed to wormable exploits.",
				Recommendation: "Disable SMBv1 immediately.",
				FixActionID:    "disable-smbv1",
			})
			rep.Remediations = append(rep.Remediations, RemediationAction{
				ID:            "disable-smbv1",
				Category:      "Antivirus & OS",
				Title:         "Disable Legacy SMBv1 Protocol",
				Description:   "Disables SMBv1 via Set-SmbServerConfiguration.",
				Kind:          "disable-smbv1",
				RequiresAdmin: true,
			})
		}

		// 4. Startup items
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
						Title:          fmt.Sprintf("Suspicious startup program '%s'", item.Name),
						Description:    fmt.Sprintf("Launches script or temp executable at login: %s", item.Command),
						Recommendation: "Review in Startup tab and disable in Task Manager if unrecognized.",
					})
				}
			}
		}

		// 5. Top Processes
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

		// 6. Winget outdated software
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
							ID: pkgID, Name: parts[0], Current: parts[2], Latest: parts[3],
						})
						rep.Findings = append(rep.Findings, Finding{
							ID:             "winget-" + pkgID,
							Category:       "Software",
							Severity:       "low",
							Title:          fmt.Sprintf("Outdated app: %s (%s -> %s)", parts[0], parts[2], parts[3]),
							Description:    fmt.Sprintf("Package ID '%s' has a newer security/bugfix release.", pkgID),
							Recommendation: fmt.Sprintf("Update via winget (%s).", pkgID),
							FixActionID:    "winget-" + pkgID,
						})
						rep.Remediations = append(rep.Remediations, RemediationAction{
							ID:          "winget-" + pkgID,
							Category:    "Software Patch",
							Title:       fmt.Sprintf("Update %s (%s -> %s)", parts[0], parts[2], parts[3]),
							Description: fmt.Sprintf("winget upgrade --id %s --exact --silent", pkgID),
							Kind:        "winget-upgrade",
							Target:      pkgID,
						})
					}
				}
			}
		}
	} else if runtime.GOOS == "darwin" {
		// macOS posture & Homebrew
		fw := "/usr/libexec/ApplicationFirewall/socketfilterfw"
		if rc, out, _ := runCmd(8*time.Second, fw, "--getglobalstate"); rc == 0 {
			low := strings.ToLower(out)
			if strings.Contains(low, "disabled") || strings.Contains(low, "state = 0") {
				rep.Findings = append(rep.Findings, Finding{
					ID:             "macos-fw-off",
					Category:       "Firewall",
					Severity:       "high",
					Title:          "macOS Application Firewall is disabled",
					Description:    "Incoming connections are not filtered by macOS Application Firewall.",
					Recommendation: "Enable Firewall in System Settings -> Network -> Firewall.",
				})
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
				}
				if json.Unmarshal([]byte(out), &parsed) == nil {
					for i, item := range parsed.Formulae {
						if i >= 15 || !safePkgRe.MatchString(item.Name) {
							continue
						}
						inst := strings.Join(item.InstalledVersions, ", ")
						rep.OutdatedApps = append(rep.OutdatedApps, OutdatedApp{
							ID: item.Name, Name: item.Name, Current: inst, Latest: item.CurrentVersion,
						})
						rep.Findings = append(rep.Findings, Finding{
							ID:             "brew-" + item.Name,
							Category:       "Software",
							Severity:       "low",
							Title:          fmt.Sprintf("Outdated Homebrew formula: %s (%s -> %s)", item.Name, inst, item.CurrentVersion),
							Description:    fmt.Sprintf("Homebrew formula '%s' has a newer version.", item.Name),
							Recommendation: fmt.Sprintf("Upgrade with 'brew upgrade %s'.", item.Name),
							FixActionID:    "brew-" + item.Name,
						})
						rep.Remediations = append(rep.Remediations, RemediationAction{
							ID:          "brew-" + item.Name,
							Category:    "Software Patch",
							Title:       fmt.Sprintf("Upgrade %s (%s -> %s)", item.Name, inst, item.CurrentVersion),
							Description: fmt.Sprintf("brew upgrade %s", item.Name),
							Kind:        "brew-upgrade",
							Target:      item.Name,
						})
					}
				}
			}
		}
	}

	rep.HealthScore = computeHealthScore(rep.Findings)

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

func explainKnownError(output string, rc int) string {
	low := strings.ToLower(output)
	switch {
	case strings.Contains(low, "0x80004005"):
		return "Error 0x80004005 (E_FAIL): Microsoft Defender is likely in passive/disabled mode because a third-party antivirus (such as Malwarebytes) is active. Run a scan inside Malwarebytes or enable Defender Periodic Scanning in Windows Security."
	case strings.Contains(low, "3221225477") || strings.Contains(low, "0xc0000005"):
		return "Exit 3221225477 (0xC0000005): The app's installer crashed or required Administrator elevation / closing the running app first. Close the app completely and retry as Administrator."
	case strings.Contains(low, "2316632065") || strings.Contains(low, "0x8a150001") || rc == 2316632065:
		return "Winget exit 2316632065 (0x8A150001): Internal installer error — usually the app (e.g., Wireshark/Npcap) is open or requires an interactive installer/reboot. Close the app and retry, or update from the app's official installer."
	case strings.Contains(low, "1618"):
		return "MSI exit 1618: Another Windows installation is already running in the background. Wait 30 seconds and retry."
	case strings.Contains(low, "access is denied") || strings.Contains(low, "administrator"):
		return "Administrator privilege required. Relaunch JN-AI as Administrator."
	default:
		return ""
	}
}

func executeAllowlistedAction(action RemediationAction) ActionResult {
	res := ActionResult{
		ActionID:  action.ID,
		Title:     action.Title,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	if action.RequiresAdmin && !isElevated() {
		res.Success = false
		res.Output = "Administrator privileges required."
		res.ErrorHint = "Relaunch JN-AI.exe and accept the UAC prompt."
		return res
	}

	var rc int
	var out, errOut string

	switch action.Kind {
	case "clean-user-temp":
		count, mb := cleanDirectorySafe(os.TempDir())
		res.Success = true
		res.Output = fmt.Sprintf("Removed %d temporary item(s) from %s (freed ~%.1f MB). Locked in-use files were safely skipped.", count, os.TempDir(), mb)
	case "clean-win-temp":
		count, mb := cleanDirectorySafe(`C:\Windows\Temp`)
		res.Success = true
		res.Output = fmt.Sprintf("Removed %d system temp item(s) from C:\\Windows\\Temp (freed ~%.1f MB).", count, mb)
	case "empty-recycle-bin":
		ps := findPowerShell()
		rc, out, errOut = runCmd(30*time.Second, ps, "-NoProfile", "-Command", "Clear-RecycleBin -Force -ErrorAction SilentlyContinue; Write-Output 'Recycle Bin emptied.'")
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
	case "flush-dns":
		if runtime.GOOS == "windows" {
			rc, out, errOut = runCmd(15*time.Second, "ipconfig", "/flushdns")
		} else {
			rc, out, errOut = runCmd(15*time.Second, "dscacheutil", "-flushcache")
		}
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
		if res.Success && res.Output == "" {
			res.Output = "DNS cache flushed successfully."
		}
	case "defender-update":
		mp := filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe")
		rc, out, errOut = runCmd(2*time.Minute, mp, "-SignatureUpdate")
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
	case "defender-quick-scan":
		mp := filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe")
		rc, out, errOut = runCmd(10*time.Minute, mp, "-Scan", "-ScanType", "1")
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
	case "winget-upgrade":
		if !safeWingetIDRe.MatchString(action.Target) || numericVersionRe.MatchString(action.Target) {
			res.Success = false
			res.Output = "Blocked non-allowlisted winget package ID."
			return res
		}
		rc, out, errOut = runCmd(4*time.Minute, "winget", "upgrade", "--id", action.Target, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements")
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
	case "brew-upgrade":
		if !safePkgRe.MatchString(action.Target) {
			res.Success = false
			res.Output = "Blocked non-allowlisted Homebrew package."
			return res
		}
		rc, out, errOut = runCmd(4*time.Minute, "brew", "upgrade", action.Target)
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
	case "enable-firewall":
		ps := findPowerShell()
		rc, out, errOut = runCmd(20*time.Second, ps, "-NoProfile", "-Command", "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True")
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
	case "block-smb-public":
		ps := findPowerShell()
		rc, out, errOut = runCmd(20*time.Second, ps, "-NoProfile", "-Command",
			"New-NetFirewallRule -DisplayName 'JN-AI Block Inbound SMB Public' -Direction Inbound -Protocol TCP -LocalPort 445 -Profile Public -Action Block -ErrorAction SilentlyContinue; Write-Output 'Inbound SMB (445) blocked on Public profile.'")
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
	case "disable-smbv1":
		ps := findPowerShell()
		rc, out, errOut = runCmd(20*time.Second, ps, "-NoProfile", "-Command", "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force")
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
	case "sfc-verify":
		rc, out, errOut = runCmd(8*time.Minute, "sfc.exe", "/verifyonly")
		res.Success = rc == 0
		res.Output = strings.TrimSpace(out + "\n" + errOut)
	case "dism-sfc-repair":
		dismRC, dismOut, dismErr := runCmd(12*time.Minute, "DISM.exe", "/Online", "/Cleanup-Image", "/RestoreHealth")
		sfcRC, sfcOut, sfcErr := runCmd(12*time.Minute, "sfc.exe", "/scannow")
		rc = sfcRC
		if dismRC != 0 && rc == 0 {
			rc = dismRC
		}
		res.Success = dismRC == 0 && sfcRC == 0
		res.Output = strings.TrimSpace(fmt.Sprintf(
			"=== DISM /RestoreHealth (exit %d) ===\n%s\n\n=== SFC /scannow (exit %d) ===\n%s",
			dismRC, strings.TrimSpace(dismOut+"\n"+dismErr), sfcRC, strings.TrimSpace(sfcOut+"\n"+sfcErr),
		))
	case "clean-registry-orphans":
		res.Success, res.Output = cleanWindowsRegistryOrphansSafe()
	default:
		res.Success = false
		res.Output = "Action kind not in strict allowlist."
		return res
	}

	if len(res.Output) > 3000 {
		res.Output = res.Output[:3000]
	}
	if res.Output == "" {
		if res.Success {
			res.Output = "Completed successfully (exit code 0)."
		} else {
			res.Output = fmt.Sprintf("Failed with exit code %d.", rc)
		}
	}
	if !res.Success {
		res.ErrorHint = explainKnownError(res.Output, rc)
	}

	stateMu.Lock()
	auditHistory = append([]ActionResult{res}, auditHistory...)
	stateMu.Unlock()
	appendAuditLog(res)
	return res
}

// countWindowsRegistryOrphans performs a safe read-only audit of leftover Startup,
// App Paths, and MUI Cache registry entries pointing to deleted .exe files on mounted drives.
func countWindowsRegistryOrphans(ps string) (int, []string) {
	if runtime.GOOS != "windows" {
		return 0, nil
	}
	script := `
$orphans = @()
function Extract-ExePath([string]$raw) {
  if (-not $raw) { return $null }
  $s = $raw.Trim()
  if ($s -match '^"([A-Za-z]:\\[^"]+?\.exe)"') { return $Matches[1] }
  if ($s -match '^([A-Za-z]:\\[^\s]+?\.exe)(?:\s|$)') { return $Matches[1] }
  return $null
}
function Is-SafeOrphan([string]$exe) {
  if (-not $exe) { return $false }
  if ($exe -match '^[A-Za-z]:\\Windows\\') { return $false }
  $root = $exe.Substring(0, 3)
  if (-not (Test-Path -LiteralPath $root)) { return $false }
  return -not (Test-Path -LiteralPath $exe)
}

# 1. HKCU Startup Run
$runPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Test-Path $runPath) {
  $props = Get-ItemProperty $runPath -ErrorAction SilentlyContinue
  foreach ($p in $props.PSObject.Properties) {
    if ($p.Name -like 'PS*') { continue }
    $exe = Extract-ExePath ([string]$p.Value)
    if (Is-SafeOrphan $exe) { $orphans += "Startup: $($p.Name)" }
  }
}

# 2. HKCU App Paths
$appPaths = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths'
if (Test-Path $appPaths) {
  foreach ($k in (Get-ChildItem $appPaths -ErrorAction SilentlyContinue)) {
    $val = (Get-ItemProperty $k.PSPath -Name '(default)' -ErrorAction SilentlyContinue).'(default)'
    $exe = Extract-ExePath ([string]$val)
    if (Is-SafeOrphan $exe) { $orphans += "AppPath: $($k.PSChildName)" }
  }
}

# 3. HKCU MUI Cache
$muiPath = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
if (Test-Path $muiPath) {
  $props = Get-ItemProperty $muiPath -ErrorAction SilentlyContinue
  foreach ($p in $props.PSObject.Properties) {
    if ($p.Name -like 'PS*') { continue }
    if ($p.Name -match '^([A-Za-z]:\\[^<>|*?]+?\.exe)') {
      $exe = $Matches[1]
      if (Is-SafeOrphan $exe) { $orphans += "MuiCache: $(Split-Path -Leaf $exe)" }
    }
  }
}

[PSCustomObject]@{ count = $orphans.Count; samples = @($orphans | Select-Object -First 5) } | ConvertTo-Json -Compress
`
	rc, out, _ := runCmd(15*time.Second, ps, "-NoProfile", "-Command", script)
	if rc != 0 || strings.TrimSpace(out) == "" {
		return 0, nil
	}
	var parsed struct {
		Count   int      `json:"count"`
		Samples []string `json:"samples"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &parsed); err != nil {
		return 0, nil
	}
	return parsed.Count, parsed.Samples
}

// cleanWindowsRegistryOrphansSafe exports native .reg backups first, then removes ONLY
// verified orphaned Startup, App Paths, and MUI Cache entries pointing to missing .exe files
// on currently mounted drives (strictly skipping C:\Windows\).
func cleanWindowsRegistryOrphansSafe() (bool, string) {
	if runtime.GOOS != "windows" {
		return false, "Windows Registry cleanup is only available on Windows."
	}
	ps := findPowerShell()
	stamp := time.Now().Format("20060102-150405")
	backupDir := filepath.Join(exeDir(), "Reports", "registry-backup-"+stamp)
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return false, fmt.Sprintf("Aborted: could not create backup folder (%v).", err)
	}

	// Step 1: Native .reg backups before modifying any key
	backups := [][2]string{
		{`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, filepath.Join(backupDir, "hkcu-run.reg")},
		{`HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths`, filepath.Join(backupDir, "hkcu-app-paths.reg")},
		{`HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`, filepath.Join(backupDir, "hkcu-muicache.reg")},
	}
	exportedCount := 0
	for _, b := range backups {
		if rc, _, _ := runCmd(15*time.Second, "reg.exe", "export", b[0], b[1], "/y"); rc == 0 {
			exportedCount++
		}
	}
	if exportedCount == 0 {
		return false, "Aborted: reg.exe backup failed before cleanup (zero changes were made)."
	}

	// Step 2: Remove only verified dead entries on mounted drives (never C:\Windows\)
	cleanScript := `
$removed = @()
function Extract-ExePath([string]$raw) {
  if (-not $raw) { return $null }
  $s = $raw.Trim()
  if ($s -match '^"([A-Za-z]:\\[^"]+?\.exe)"') { return $Matches[1] }
  if ($s -match '^([A-Za-z]:\\[^\s]+?\.exe)(?:\s|$)') { return $Matches[1] }
  return $null
}
function Is-SafeOrphan([string]$exe) {
  if (-not $exe) { return $false }
  if ($exe -match '^[A-Za-z]:\\Windows\\') { return $false }
  $root = $exe.Substring(0, 3)
  if (-not (Test-Path -LiteralPath $root)) { return $false }
  return -not (Test-Path -LiteralPath $exe)
}

$runPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Test-Path $runPath) {
  $props = Get-ItemProperty $runPath -ErrorAction SilentlyContinue
  foreach ($p in $props.PSObject.Properties) {
    if ($p.Name -like 'PS*') { continue }
    $exe = Extract-ExePath ([string]$p.Value)
    if (Is-SafeOrphan $exe) {
      Remove-ItemProperty -Path $runPath -Name $p.Name -ErrorAction SilentlyContinue
      $removed += "Startup: $($p.Name)"
    }
  }
}

$appPaths = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths'
if (Test-Path $appPaths) {
  foreach ($k in (Get-ChildItem $appPaths -ErrorAction SilentlyContinue)) {
    $val = (Get-ItemProperty $k.PSPath -Name '(default)' -ErrorAction SilentlyContinue).'(default)'
    $exe = Extract-ExePath ([string]$val)
    if (Is-SafeOrphan $exe) {
      Remove-Item -LiteralPath $k.PSPath -Recurse -Force -ErrorAction SilentlyContinue
      $removed += "AppPath: $($k.PSChildName)"
    }
  }
}

$muiPath = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
if (Test-Path $muiPath) {
  $props = Get-ItemProperty $muiPath -ErrorAction SilentlyContinue
  foreach ($p in $props.PSObject.Properties) {
    if ($p.Name -like 'PS*') { continue }
    if ($p.Name -match '^([A-Za-z]:\\[^<>|*?]+?\.exe)') {
      $exe = $Matches[1]
      if (Is-SafeOrphan $exe) {
        Remove-ItemProperty -Path $muiPath -Name $p.Name -ErrorAction SilentlyContinue
        $removed += "MuiCache: $(Split-Path -Leaf $exe)"
      }
    }
  }
}

[PSCustomObject]@{ count = $removed.Count; items = @($removed | Select-Object -First 20) } | ConvertTo-Json -Compress
`
	rc, out, errOut := runCmd(30*time.Second, ps, "-NoProfile", "-Command", cleanScript)
	if rc != 0 {
		return false, fmt.Sprintf("Registry cleanup exited with code %d: %s\nBackup preserved at: %s", rc, strings.TrimSpace(out+"\n"+errOut), backupDir)
	}
	var parsed struct {
		Count int      `json:"count"`
		Items []string `json:"items"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &parsed); err != nil {
		return true, fmt.Sprintf("Registry cleanup completed. Backup saved to: %s", backupDir)
	}
	if parsed.Count == 0 {
		return true, fmt.Sprintf("No orphaned registry entries needed removal. Backup saved to: %s", backupDir)
	}
	return true, fmt.Sprintf(
		"Safely removed %d orphaned registry entries:\n- %s\n\nAutomatic .reg undo backup saved to:\n%s",
		parsed.Count, strings.Join(parsed.Items, "\n- "), backupDir,
	)
}
