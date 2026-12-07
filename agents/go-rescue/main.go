// JN Rescue AI v2.0 — Standalone Portable Windows & macOS Security, Cleanup, Network & AI Toolkit.
package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed ui.html
var embeddedUI string

//go:embed logo.png
var embeddedLogo []byte

var (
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

func saveReportToUSB(rep *TriageReport) {
	reportsDir := filepath.Join(exeDir(), "Reports")
	_ = os.MkdirAll(reportsDir, 0o755)
	if jsonBytes, err := json.MarshalIndent(rep, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(reportsDir, fmt.Sprintf("JN-AI-%s.json", rep.Hostname)), jsonBytes, 0o600)
	}
	_ = os.WriteFile(filepath.Join(reportsDir, fmt.Sprintf("JN-AI-%s.md", rep.Hostname)), []byte(buildMarkdownReport(rep)), 0o600)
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

func buildMarkdownReport(rep *TriageReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# JN AI — Security & Health Report (%s)\n\n", rep.Hostname)
	fmt.Fprintf(&b, "- **Health Score:** %d / 100\n- **OS / Arch:** %s / %s\n- **Administrator:** %v\n- **Scanned At:** %s\n- **Cleanup Recoverable:** %.1f MB\n- **Home Network:** %s (Gateway: %s, %d LAN devices)\n\n",
		rep.HealthScore, rep.OS, rep.Arch, rep.IsAdmin, rep.ScannedAt, rep.Cleanup.TotalMB, rep.Network.LocalIP, rep.Network.Gateway, len(rep.Network.LanDevices))
	b.WriteString("## Findings\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("_No security findings detected._\n")
	} else {
		for i, f := range rep.Findings {
			fmt.Fprintf(&b, "%d. **[%s] %s** (%s) — %s  \n   _Recommendation:_ %s\n",
				i+1, strings.ToUpper(f.Severity), f.Title, f.Category, f.Description, f.Recommendation)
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
	noElevate := flag.Bool("no-elevate", false, "Skip automatic Windows UAC Admin elevation")
	elevatedAttempt := flag.Bool("elevated-attempt", false, "Internal flag preventing UAC loop")
	cloudURLFlag := flag.String("cloud-url", defaultCloudPortalURL, "JN AI Cloud Portal URL")
	cloudTokenFlag := flag.String("cloud-token", "", "JN AI Cloud Sync Key (auto-connects on startup)")
	flag.Parse()

	// Automatically trigger standard Windows UAC prompt so Admin fixes work out of the box!
	if runtime.GOOS == "windows" && !*noElevate && !*elevatedAttempt && !isElevated() {
		fmt.Println("[JN AI] Requesting Windows Administrator privileges (UAC)...")
		if relaunchElevatedOnWindows(*port, *noBrowser, *cloudURLFlag, *cloudTokenFlag) {
			return
		}
		fmt.Println("[JN AI] Continuing in standard user mode.")
	}

	if strings.TrimSpace(*cloudTokenFlag) != "" {
		go func() {
			if _, err := connectCloud(*cloudURLFlag, *cloudTokenFlag); err != nil {
				fmt.Printf("[JN AI Cloud] Auto-connect warning: %v\n", err)
			} else {
				fmt.Printf("[JN AI Cloud] Connected to %s (polling for approved remote fixes)\n", *cloudURLFlag)
			}
		}()
	}

	// Auto-start portable USB llama-server in the background (zero installation on target PC/Mac!)
	startPortableUSBLLM()
	defer stopPortableUSBLLM()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		stopPortableUSBLLM()
		os.Exit(0)
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/logo.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(embeddedLogo)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(embeddedUI))
	})

	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		rep := runFullTriage()
		syncReportToCloudAsync(rep)
		writeJSON(w, 200, rep)
	})

	mux.HandleFunc("/api/cloud/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		var req struct {
			URL   string `json:"url"`
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "Invalid JSON"})
			return
		}
		st, err := connectCloud(req.URL, req.Token)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "cloud": st})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "cloud": st})
	})

	mux.HandleFunc("/api/cloud/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "cloud": disconnectCloud()})
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		stateMu.RLock()
		defer stateMu.RUnlock()
		writeJSON(w, 200, map[string]any{
			"report":       latestReport,
			"history":      auditHistory,
			"local_llm":    detectLocalLLM(),
			"portable_llm": portableLLMInfo(),
			"llm_download": getLlamaDownloadStatus(),
			"is_admin":     isElevated(),
			"online":       checkInternetOnline(),
			"cloud":        getCloudStatus(),
		})
	})

	mux.HandleFunc("/api/llm/download", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, 200, map[string]any{
				"status":  getLlamaDownloadStatus(),
				"catalog": offlineModelCatalog,
			})
		case http.MethodPost:
			var req struct {
				ModelID string `json:"model_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			writeJSON(w, 200, startLocalLlamaDownload(req.ModelID))
		default:
			writeJSON(w, 405, map[string]string{"error": "GET or POST required"})
		}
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
		writeJSON(w, 200, executeAllowlistedAction(action))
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
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="JN-AI-%s.md"`, rep.Hostname))
		_, _ = w.Write([]byte(buildMarkdownReport(rep)))
	})

	mux.HandleFunc("/api/chat/verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		var req ChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "Invalid JSON"})
			return
		}
		apiKey := strings.TrimSpace(req.APIKey)
		if apiKey == "" {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "Please paste an API key first."})
			return
		}
		mode := req.Mode
		if mode == "auto" || mode == "local_llm" || mode == "" {
			switch {
			case strings.HasPrefix(apiKey, "sk-ant-"):
				mode = "claude"
			case strings.HasPrefix(apiKey, "sk-"):
				mode = "openai"
			default:
				mode = "gemini"
			}
		}

		pingReq := ChatRequest{Question: "Reply with OK only.", Mode: mode, APIKey: apiKey}
		var label string
		var err error
		switch mode {
		case "gemini":
			_, label, err = askGeminiMultimodal(r.Context(), apiKey, "", pingReq)
		case "openai":
			_, label, err = askOpenAICloud(r.Context(), apiKey, "", pingReq)
		case "claude":
			_, label, err = askClaudeCloud(r.Context(), apiKey, "", pingReq)
		default:
			writeJSON(w, 200, map[string]any{"ok": false, "error": "Unsupported provider."})
			return
		}
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "mode": mode, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "mode": mode, "provider": label})
	})

	mux.HandleFunc("/api/image", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 12*1024*1024)
		var req struct {
			Prompt       string `json:"prompt"`
			ImageDataURL string `json:"image_data_url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "Invalid JSON payload"})
			return
		}
		if strings.TrimSpace(req.Prompt) == "" {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "Prompt is required"})
			return
		}
		outURL, modelLabel, err := askJNCloudImage(r.Context(), req.Prompt, req.ImageDataURL)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "model": modelLabel, "image_data_url": outURL})
	})

	mux.HandleFunc("/api/chat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		// Allow up to 12 MB JSON body for base64 image/PDF attachments
		r.Body = http.MaxBytesReader(w, r.Body, 12*1024*1024)
		var req ChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "Invalid request or file exceeds 8 MB limit."})
			return
		}

		stateMu.RLock()
		rep := latestReport
		stateMu.RUnlock()
		sysCtx := buildSystemContext(rep)

		apiKey := strings.TrimSpace(req.APIKey)
		if apiKey == "" {
			apiKey = strings.TrimSpace(req.GeminiKey)
		}

		// Auto-detect cloud provider from API key prefix when mode == "auto"
		effectiveMode := req.Mode
		if effectiveMode == "auto" && apiKey != "" {
			switch {
			case strings.HasPrefix(apiKey, "sk-ant-"):
				effectiveMode = "claude"
			case strings.HasPrefix(apiKey, "sk-"):
				effectiveMode = "openai"
			default:
				effectiveMode = "gemini"
			}
		}

		if strings.HasPrefix(effectiveMode, "cf_") || effectiveMode == "cloud_llama" {
			ans, label, err := askJNCloudLlama(r.Context(), sysCtx, req)
			if err != nil {
				writeJSON(w, 200, map[string]string{
					"provider": "JN Cloud AI Error",
					"answer":   fmt.Sprintf("Could not reach JN Cloud AI: %v\n\nCheck your Internet connection, click '⬇ Download Local AI' for offline use, or paste a Gemini / OpenAI / Claude API key.", err),
				})
				return
			}
			writeJSON(w, 200, map[string]string{"provider": label, "answer": ans})
			return
		}

		switch effectiveMode {

		case "gemini":
			if apiKey == "" {
				writeJSON(w, 200, map[string]string{
					"provider": "Gemini Setup Required",
					"answer":   "Please paste your Google Gemini API key (AIza...) in the API Key field above (stored in browser memory only), or switch to 'JN Cloud AI (Meta Llama 3.1)'.",
				})
				return
			}
			ans, label, err := askGeminiMultimodal(r.Context(), apiKey, sysCtx, req)
			if err != nil {
				writeJSON(w, 200, map[string]string{
					"provider": "Gemini Cloud Error",
					"answer":   fmt.Sprintf("Could not reach Gemini API: %v\n\nVerify your API key and Internet connection.", err),
				})
				return
			}
			writeJSON(w, 200, map[string]string{"provider": label, "answer": ans})
			return

		case "openai":
			if apiKey == "" {
				writeJSON(w, 200, map[string]string{
					"provider": "OpenAI Setup Required",
					"answer":   "Please paste your OpenAI ChatGPT API key (sk-...) in the API Key field above (browser memory only), or switch to 'JN Cloud AI (Meta Llama 3.1)'.",
				})
				return
			}
			ans, label, err := askOpenAICloud(r.Context(), apiKey, sysCtx, req)
			if err != nil {
				writeJSON(w, 200, map[string]string{
					"provider": "OpenAI Cloud Error",
					"answer":   fmt.Sprintf("Could not reach OpenAI API: %v\n\nVerify your API key and Internet connection.", err),
				})
				return
			}
			writeJSON(w, 200, map[string]string{"provider": label, "answer": ans})
			return

		case "claude":
			if apiKey == "" {
				writeJSON(w, 200, map[string]string{
					"provider": "Claude Setup Required",
					"answer":   "Please paste your Anthropic Claude API key (sk-ant-...) in the API Key field above (browser memory only), or switch to 'JN Cloud AI (Meta Llama 3.1)'.",
				})
				return
			}
			ans, label, err := askClaudeCloud(r.Context(), apiKey, sysCtx, req)
			if err != nil {
				writeJSON(w, 200, map[string]string{
					"provider": "Claude Cloud Error",
					"answer":   fmt.Sprintf("Could not reach Anthropic Claude API: %v\n\nVerify your API key and Internet connection.", err),
				})
				return
			}
			writeJSON(w, 200, map[string]string{"provider": label, "answer": ans})
			return
		}

		if effectiveMode == "local_llm" || effectiveMode == "auto" {
			localURL := req.LocalURL
			model := req.Model
			pInfo := portableLLMInfo()
			hasManagedLocal := isLlamaHealthOK(portableLLM.port)

			// In Auto mode: use managed USB/Downloaded Local AI first; otherwise prefer Free Cloud AI when online
			// so background Ollama/LM Studio without matching models never breaks chat!
			if effectiveMode == "auto" && !hasManagedLocal && localURL == "" && checkInternetOnline() {
				if ans, label, err := askJNCloudLlama(r.Context(), sysCtx, req); err == nil {
					writeJSON(w, 200, map[string]string{"provider": label, "answer": ans})
					return
				}
			}

			if localURL == "" {
				if hasManagedLocal {
					localURL = fmt.Sprintf("http://127.0.0.1:%d/v1/chat/completions", portableLLM.port)
					if model == "" {
						model = portableLLM.modelName
						if model == "" {
							model = "local-model"
						}
					}
				} else if ollamaModel := detectOllamaFirstModel(); ollamaModel != "" {
					localURL = "http://127.0.0.1:11434/v1/chat/completions"
					if model == "" {
						model = ollamaModel
					}
				} else if strings.Contains(detectLocalLLM(), "1234") {
					localURL = "http://127.0.0.1:1234/v1/chat/completions"
					if model == "" {
						model = "local-model"
					}
				}
			}
			if localURL != "" {
				ans, err := askLocalOpenAICompat(r.Context(), localURL, model, sysCtx, req)
				if err == nil {
					provider := "Local Offline AI"
					if pInfo["source"] == "usb" {
						provider = "USB Offline AI (Pendrive)"
					}
					if strings.Contains(localURL, "11434") {
						provider = "Ollama (" + model + ")"
					} else if strings.Contains(localURL, "1234") {
						provider = "LM Studio (Local)"
					}
					writeJSON(w, 200, map[string]string{"provider": provider, "answer": ans})
					return
				}
				// Graceful automatic fallback to Free Cloud AI if local server failed in Auto mode!
				if effectiveMode == "auto" {
					if ansCloud, labelCloud, errCloud := askJNCloudLlama(r.Context(), sysCtx, req); errCloud == nil {
						writeJSON(w, 200, map[string]string{"provider": labelCloud, "answer": ansCloud})
						return
					}
				}
				writeJSON(w, 200, map[string]string{
					"provider": "Local AI Error",
					"answer":   fmt.Sprintf("Local LLM error: %v", err),
				})
				return
			}
			if effectiveMode == "auto" {
				ans, label, err := askJNCloudLlama(r.Context(), sysCtx, req)
				if err == nil {
					writeJSON(w, 200, map[string]string{"provider": label, "answer": ans})
					return
				}
				writeJSON(w, 200, map[string]string{
					"provider": "JN Cloud AI Error",
					"answer":   fmt.Sprintf("Could not reach JN Cloud AI: %v\n\nCheck your Internet connection, click '⬇ Download Local AI' for offline use, or paste a Gemini / OpenAI / Claude API key.", err),
				})
				return
			}
		}

		writeJSON(w, 200, map[string]string{
			"provider": "JN AI Assistant",
			"answer":   offlineAssistantAnswer(req, rep),
		})
	})

	var ln net.Listener
	var err error
	actualPort := *port
	for tryPort := *port; tryPort < *port+20; tryPort++ {
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tryPort))
		if err == nil {
			actualPort = tryPort
			break
		}
	}
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Could not start local console: %v\n", err)
			os.Exit(1)
		}
		actualPort = ln.Addr().(*net.TCPAddr).Port
	}
	addr := fmt.Sprintf("127.0.0.1:%d", actualPort)
	url := "http://" + addr

	fmt.Printf("============================================================\n")
	fmt.Printf("  JN AI — Portable Security, Cleanup & AI Suite\n")
	fmt.Printf("  Console URL: %s  (Admin: %v)\n", url, isElevated())
	fmt.Printf("  Close this window before ejecting your USB drive.\n")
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
