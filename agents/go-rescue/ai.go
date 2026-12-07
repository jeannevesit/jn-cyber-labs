package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

type ChatAttachment struct {
	FileName   string `json:"file_name"`
	MimeType   string `json:"mime_type"`
	DataBase64 string `json:"data_base64"`
}

type ChatTurn struct {
	Role    string `json:"role"` // "user" | "assistant"
	Content string `json:"content"`
}

type ChatRequest struct {
	Question   string          `json:"question"`
	History    []ChatTurn      `json:"history,omitempty"`
	Mode       string          `json:"mode"` // auto | local_llm | gemini | openai | claude
	WebSearch  bool            `json:"web_search"`
	APIKey     string          `json:"api_key"`
	GeminiKey  string          `json:"gemini_key"` // backwards-compatible alias
	LocalURL   string          `json:"local_url"`
	Model      string          `json:"model"`
	Attachment *ChatAttachment `json:"attachment,omitempty"`
}

var (
	thinkBlockRe = regexp.MustCompile(`(?s)<think>.*?</think>`)
	rssItemRe    = regexp.MustCompile(`(?is)<item>([\s\S]*?)</item>`)
	rssTitleRe   = regexp.MustCompile(`(?is)<title>([\s\S]*?)</title>`)
	rssPubRe     = regexp.MustCompile(`(?is)<pubDate>([\s\S]*?)</pubDate>`)
	rssSourceRe  = regexp.MustCompile(`(?is)<source[^>]*>([\s\S]*?)</source>`)
	cdataRe      = regexp.MustCompile(`(?is)<!\[CDATA\[([\s\S]*?)\]\]>`)
	numEntRe     = regexp.MustCompile(`&#(\d+);`)
	hexEntRe     = regexp.MustCompile(`&#x([0-9a-fA-F]+);`)
	htmlTagRe    = regexp.MustCompile(`<[^>]+>`)
)

type PortableLLMState struct {
	mu          sync.Mutex
	cmd         *exec.Cmd
	status      string // "not_found" | "starting" | "ready" | "error"
	source      string // "none" | "usb" | "local"
	modelName   string
	serverPath  string
	lastError   string
	port        int
}

var portableLLM = &PortableLLMState{
	status: "not_found",
	source: "none",
	port:   8081,
}

type llmCandidateRoot struct {
	path   string
	source string
}

func usbRootCandidates() []llmCandidateRoot {
	d := exeDir()
	return []llmCandidateRoot{
		{path: d, source: "usb"},
		{path: filepath.Clean(filepath.Join(d, "..", "..", "..")), source: "usb"}, // macOS .app/Contents/Resources -> parent folder
		{path: ".", source: "usb"},
		{path: localLlamaBaseDir(), source: "local"}, // downloaded local Llama (~/.jn-ai/LLM)
	}
}

func findPortableLLMBinaryAndModel() (string, string, string, string, string) {
	var subDir, binName string
	switch runtime.GOOS {
	case "windows":
		if runtime.GOARCH == "arm64" {
			subDir = "win-arm64"
		} else {
			subDir = "win-x64"
		}
		binName = "llama-server.exe"
	case "darwin":
		subDir = "mac-arm64"
		binName = "llama-server"
	default:
		subDir = "linux-x64"
		binName = "llama-server"
	}

	for _, cand := range usbRootCandidates() {
		llmDir := filepath.Join(cand.path, "LLM")
		modelsDir := filepath.Join(llmDir, "models")
		binRoot := filepath.Join(llmDir, subDir)

		var foundModel, foundMMProj string
		if entries, err := os.ReadDir(modelsDir); err == nil {
			for _, e := range entries {
				name := e.Name()
				low := strings.ToLower(name)
				if e.IsDir() || strings.HasPrefix(name, "._") || !strings.HasSuffix(low, ".gguf") {
					continue
				}
				if strings.Contains(low, "mmproj") {
					foundMMProj = filepath.Join(modelsDir, name)
				} else if foundModel == "" {
					foundModel = filepath.Join(modelsDir, name)
				}
			}
		}
		if foundModel == "" {
			continue
		}

		var foundBin string
		_ = filepath.WalkDir(binRoot, func(path string, d os.DirEntry, err error) error {
			if err != nil || foundBin != "" {
				return nil
			}
			if !d.IsDir() && strings.EqualFold(d.Name(), binName) {
				foundBin = path
			}
			return nil
		})
		if foundBin != "" {
			return foundBin, foundModel, foundMMProj, filepath.Base(foundModel), cand.source
		}
	}
	return "", "", "", "", "none"
}

func startPortableUSBLLM() {
	portableLLM.mu.Lock()
	if portableLLM.cmd != nil {
		portableLLM.mu.Unlock()
		return
	}
	binPath, modelPath, mmprojPath, modelName, srcKind := findPortableLLMBinaryAndModel()
	if binPath == "" || modelPath == "" {
		portableLLM.status = "not_found"
		portableLLM.source = "none"
		portableLLM.mu.Unlock()
		return
	}

	if isLlamaHealthOK(portableLLM.port) {
		portableLLM.status = "ready"
		portableLLM.source = srcKind
		portableLLM.modelName = modelName
		portableLLM.serverPath = binPath
		portableLLM.mu.Unlock()
		return
	}

	portableLLM.status = "starting"
	portableLLM.source = srcKind
	portableLLM.modelName = modelName
	portableLLM.serverPath = binPath

	threads := runtime.NumCPU() - 1
	if threads < 2 {
		threads = 2
	}
	if threads > 8 {
		threads = 8
	}

	args := []string{
		"-m", modelPath,
		"--host", "127.0.0.1",
		"--port", fmt.Sprintf("%d", portableLLM.port),
		"--ctx-size", "4096",
		"--threads", fmt.Sprintf("%d", threads),
	}
	if mmprojPath != "" {
		args = append(args, "--mmproj", mmprojPath)
	}

	cmd := exec.Command(binPath, args...)
	cmd.Dir = filepath.Dir(binPath)
	// Ensure macOS finds adjacent dylibs inside the portable folder
	if runtime.GOOS == "darwin" {
		cmd.Env = append(os.Environ(), "DYLD_LIBRARY_PATH="+filepath.Dir(binPath))
	}

	logPath := filepath.Join(os.TempDir(), "jn-rescue-llama.log")
	if lf, err := os.Create(logPath); err == nil {
		cmd.Stdout = lf
		cmd.Stderr = lf
	}

	if err := cmd.Start(); err != nil {
		portableLLM.status = "error"
		portableLLM.lastError = err.Error()
		portableLLM.mu.Unlock()
		fmt.Printf("[Portable LLM] Failed to start %s: %v\n", binPath, err)
		return
	}

	portableLLM.cmd = cmd
	portableLLM.mu.Unlock()
	fmt.Printf("[Portable LLM] Loading %s from USB on http://127.0.0.1:%d ...\n", modelName, portableLLM.port)

	// Poll /health in background until model finishes loading into RAM
	go func() {
		deadline := time.Now().Add(90 * time.Second)
		for time.Now().Before(deadline) {
			if isLlamaHealthOK(portableLLM.port) {
				portableLLM.mu.Lock()
				portableLLM.status = "ready"
				portableLLM.mu.Unlock()
				fmt.Printf("[Portable LLM] READY! Running %s 100%% offline from USB.\n", modelName)
				return
			}
			time.Sleep(800 * time.Millisecond)
		}
		portableLLM.mu.Lock()
		if portableLLM.status == "starting" {
			portableLLM.status = "error"
			portableLLM.lastError = "Timed out waiting for portable llama-server to load model."
		}
		portableLLM.mu.Unlock()
	}()
}

func stopPortableUSBLLM() {
	portableLLM.mu.Lock()
	defer portableLLM.mu.Unlock()
	if portableLLM.cmd != nil && portableLLM.cmd.Process != nil {
		_ = portableLLM.cmd.Process.Kill()
		portableLLM.cmd = nil
	}
}

func isLlamaHealthOK(port int) bool {
	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/health", port))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func portableLLMInfo() map[string]string {
	portableLLM.mu.Lock()
	defer portableLLM.mu.Unlock()
	return map[string]string{
		"status": portableLLM.status,
		"source": portableLLM.source,
		"model":  portableLLM.modelName,
		"error":  portableLLM.lastError,
	}
}

func detectOllamaFirstModel() string {
	client := &http.Client{Timeout: 650 * time.Millisecond}
	resp, err := client.Get("http://127.0.0.1:11434/api/tags")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	var parsed struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&parsed); err != nil {
		return ""
	}
	for _, m := range parsed.Models {
		if strings.TrimSpace(m.Name) != "" {
			return strings.TrimSpace(m.Name)
		}
	}
	return ""
}

func detectLocalLLM() string {
	portableLLM.mu.Lock()
	st := portableLLM.status
	src := portableLLM.source
	mName := portableLLM.modelName
	portableLLM.mu.Unlock()

	if st == "ready" || isLlamaHealthOK(8081) {
		prefix := "Local AI"
		if src == "usb" {
			prefix = "USB Offline AI"
		}
		if mName != "" {
			return fmt.Sprintf("%s (%s)", prefix, mName)
		}
		return prefix + " (localhost:8081)"
	}
	if st == "starting" {
		if src == "usb" {
			return fmt.Sprintf("Loading USB Offline AI (%s)...", mName)
		}
		return fmt.Sprintf("Loading Local AI (%s)...", mName)
	}

	if ollamaModel := detectOllamaFirstModel(); ollamaModel != "" {
		return fmt.Sprintf("Ollama (%s · localhost:11434)", ollamaModel)
	}

	client := &http.Client{Timeout: 650 * time.Millisecond}
	if resp, err := client.Get("http://127.0.0.1:1234/v1/models"); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return "LM Studio (localhost:1234)"
		}
	}
	return ""
}

func buildSystemContext(rep *TriageReport) string {
	if rep == nil {
		return "No system scan has been run yet on this PC."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s (%s/%s, Admin=%v, HealthScore=%d/100, Internet=%v).\n",
		rep.Hostname, rep.OS, rep.Arch, rep.IsAdmin, rep.HealthScore, rep.InternetOnline)
	fmt.Fprintf(&b, "Network: LocalIP=%s, Gateway=%s, Profile=%s, LAN Devices=%d, Risky Ports=%d.\n",
		rep.Network.LocalIP, rep.Network.Gateway, rep.Network.NetworkType, len(rep.Network.LanDevices), len(rep.Network.ListeningRisk))
	if len(rep.Findings) > 0 {
		fmt.Fprintf(&b, "Findings (%d):\n", len(rep.Findings))
		for i, f := range rep.Findings {
			if i >= 15 {
				break
			}
			fmt.Fprintf(&b, "- [%s] %s (%s): %s\n", strings.ToUpper(f.Severity), f.Title, f.Category, f.Description)
		}
	}
	return b.String()
}

func extractAttachmentText(att *ChatAttachment) string {
	if att == nil || att.DataBase64 == "" {
		return ""
	}
	low := strings.ToLower(att.FileName)
	if strings.HasPrefix(att.MimeType, "text/") ||
		strings.HasSuffix(low, ".log") ||
		strings.HasSuffix(low, ".csv") ||
		strings.HasSuffix(low, ".json") ||
		strings.HasSuffix(low, ".txt") ||
		strings.HasSuffix(low, ".md") ||
		strings.HasSuffix(low, ".py") ||
		strings.HasSuffix(low, ".xml") ||
		strings.HasSuffix(low, ".yaml") ||
		strings.HasSuffix(low, ".yml") {
		raw, err := base64.StdEncoding.DecodeString(att.DataBase64)
		if err == nil {
			txt := string(raw)
			if len(txt) > 14000 {
				txt = txt[:14000] + "\n...[truncated]"
			}
			return txt
		}
	}
	return ""
}

func decodeXMLEntitiesGo(s string) string {
	s = cdataRe.ReplaceAllString(s, "$1")
	s = numEntRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := numEntRe.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		var code int
		_, _ = fmt.Sscanf(sub[1], "%d", &code)
		if code > 0 {
			return string(rune(code))
		}
		return m
	})
	s = hexEntRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := hexEntRe.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		var code int
		_, _ = fmt.Sscanf(sub[1], "%x", &code)
		if code > 0 {
			return string(rune(code))
		}
		return m
	})
	s = htmlTagRe.ReplaceAllString(s, " ")
	r := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", "\"", "&apos;", "'", "&#39;", "'", "&#x27;", "'")
	s = r.Replace(s)
	return strings.Join(strings.Fields(s), " ")
}

func parseRSSItemsGo(xmlStr string, limit int) []string {
	var out []string
	for _, m := range rssItemRe.FindAllStringSubmatch(xmlStr, limit+3) {
		block := m[1]
		tm := rssTitleRe.FindStringSubmatch(block)
		if len(tm) < 2 {
			continue
		}
		title := decodeXMLEntitiesGo(tm[1])
		if title == "" {
			continue
		}
		var metaParts []string
		if sm := rssSourceRe.FindStringSubmatch(block); len(sm) >= 2 {
			if src := decodeXMLEntitiesGo(sm[1]); src != "" {
				metaParts = append(metaParts, src)
			}
		}
		if pm := rssPubRe.FindStringSubmatch(block); len(pm) >= 2 {
			if pub := decodeXMLEntitiesGo(pm[1]); pub != "" {
				metaParts = append(metaParts, pub)
			}
		}
		if len(metaParts) > 0 {
			out = append(out, fmt.Sprintf("%s (%s)", title, strings.Join(metaParts, " · ")))
		} else {
			out = append(out, title)
		}
		if len(out) >= limit {
			break
		}
	}
	return out
}

func fetchFreeWebSnippets(query string) string {
	cleanQ := strings.TrimSpace(query)
	if !checkInternetOnline() || cleanQ == "" {
		return ""
	}
	if len(cleanQ) > 280 {
		cleanQ = cleanQ[:280]
	}
	lowQ := strings.ToLower(cleanQ)
	isPT := strings.ContainsAny(lowQ, "áàâãéêíóôõúç") ||
		strings.Contains(lowQ, "notícia") || strings.Contains(lowQ, "noticias") ||
		strings.Contains(lowQ, "hoje") || strings.Contains(lowQ, "brasil") ||
		strings.Contains(lowQ, "qual ") || strings.Contains(lowQ, "quem ") ||
		strings.Contains(lowQ, "manchetes") || strings.Contains(lowQ, "agora")

	isGenericNews := strings.Contains(lowQ, "notícia") || strings.Contains(lowQ, "noticias") ||
		strings.Contains(lowQ, "manchete") || strings.Contains(lowQ, "headlines") ||
		strings.Contains(lowQ, "top news") || strings.Contains(lowQ, "breaking news")

	client := &http.Client{Timeout: 4500 * time.Millisecond}
	fetchFeed := func(feedURL string) []string {
		req, err := http.NewRequest("GET", feedURL, nil)
		if err != nil {
			return nil
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")
		req.Header.Set("Accept", "application/rss+xml, application/xml, text/xml")
		resp, err := client.Do(req)
		if err != nil {
			return nil
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		if err != nil {
			return nil
		}
		return parseRSSItemsGo(string(b), 6)
	}

	var snippets []string
	source := ""

	if isGenericNews {
		feeds := []string{"https://feeds.bbci.co.uk/news/world/rss.xml", "https://rss.nytimes.com/services/xml/rss/nyt/World.xml"}
		if isPT {
			feeds = []string{"https://feeds.bbci.co.uk/portuguese/rss.xml", "https://g1.globo.com/rss/g1/"}
		}
		for _, f := range feeds {
			if items := fetchFeed(f); len(items) > 0 {
				snippets = items
				if strings.Contains(f, "bbc") {
					source = "BBC News Live"
				} else if strings.Contains(f, "g1") {
					source = "G1 Globo Live"
				} else {
					source = "World News Live"
				}
				break
			}
		}
	}

	if len(snippets) == 0 {
		mkt := "en-US"
		hl := "hl=en-US&gl=US&ceid=US:en"
		if isPT {
			mkt = "pt-BR"
			hl = "hl=pt-BR&gl=BR&ceid=BR:pt-419"
		}
		searchFeeds := []struct {
			name string
			u    string
		}{
			{"Bing News Live", fmt.Sprintf("https://www.bing.com/news/search?q=%s&format=rss&mkt=%s", url.QueryEscape(cleanQ), mkt)},
			{"Google News Live", fmt.Sprintf("https://news.google.com/rss/search?q=%s&%s", url.QueryEscape(cleanQ), hl)},
		}
		for _, sf := range searchFeeds {
			if items := fetchFeed(sf.u); len(items) > 0 {
				snippets = items
				source = sf.name
				break
			}
		}
	}

	if len(snippets) == 0 {
		wikiHost := "en.wikipedia.org"
		if isPT {
			wikiHost = "pt.wikipedia.org"
		}
		wikiURL := fmt.Sprintf("https://%s/w/api.php?action=query&list=search&srsearch=%s&utf8=&format=json&srlimit=4", wikiHost, url.QueryEscape(cleanQ))
		if req, err := http.NewRequest("GET", wikiURL, nil); err == nil {
			req.Header.Set("User-Agent", "JN-AI-Portable/2.1 (https://ai.jeannevesit.com)")
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				var wj struct {
					Query struct {
						Search []struct {
							Title   string `json:"title"`
							Snippet string `json:"snippet"`
						} `json:"search"`
					} `json:"query"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&wj) == nil {
					for _, it := range wj.Query.Search {
						if it.Title != "" && it.Snippet != "" {
							snippets = append(snippets, it.Title+": "+decodeXMLEntitiesGo(it.Snippet))
						}
					}
					if len(snippets) > 0 {
						source = "Wikipedia Live"
					}
				}
			}
		}
	}

	if len(snippets) == 0 {
		return ""
	}
	today := time.Now().Format("2006-01-02")
	return fmt.Sprintf("Live Web Search Results (%s, %s):\n- %s", source, today, strings.Join(snippets, "\n- "))
}

func buildRealTimeClockAndPDFRule() string {
	now := time.Now()
	return fmt.Sprintf(
		"CRITICAL REAL-TIME CLOCK: Today's exact date is %s (%s), and the current year is %d. ALWAYS trust this real-time system clock over your older training cutoff — NEVER claim the current year is 2023 or 2024.\n"+
			"BUILT-IN PDF & DOCUMENT EDITOR: This JN AI desktop application automatically compiles your response into a real downloadable .pdf file using its built-in PDF-Lib engine whenever the user attaches a PDF/document or asks to edit, rewrite, translate, fill, or generate a PDF. NEVER tell the user that you cannot edit or generate PDFs, and NEVER tell them to use external software like Adobe Acrobat or Smallpdf! Instead, directly output the complete, revised, ready-to-download document text cleanly structured with # Headings and clear paragraphs/bullets.",
		now.Format("2006-01-02"), now.Format(time.RFC1123), now.Year(),
	)
}

func askLocalOpenAICompat(ctx context.Context, baseURL, model, sysCtx string, req ChatRequest) (string, error) {
	webCtx := ""
	if req.WebSearch {
		webCtx = fetchFreeWebSnippets(req.Question)
	}
	systemMsg := fmt.Sprintf(
		"You are JN AI, a smart general-purpose, document & PDF editing, Excel, IT troubleshooting, and cybersecurity assistant running locally from the portable JN AI toolkit.\n%s\nAnswer clearly and directly in the same language the user writes (Portuguese or English). Only mention the PC scan context if the user asks about their computer or security.\n\nOptional PC Diagnostic Context:\n%s",
		buildRealTimeClockAndPDFRule(), sysCtx,
	)
	if webCtx != "" {
		systemMsg += "\n\nUse these fresh web search results to answer accurately:\n" + webCtx
	}

	messages := []map[string]any{
		{"role": "system", "content": systemMsg},
	}
	// Keep last 8 turns for natural multi-turn ChatGPT-style conversation
	start := 0
	if len(req.History) > 8 {
		start = len(req.History) - 8
	}
	for _, turn := range req.History[start:] {
		if turn.Role == "user" || turn.Role == "assistant" {
			messages = append(messages, map[string]any{
				"role":    turn.Role,
				"content": turn.Content,
			})
		}
	}

	var userContent any = req.Question
	if req.Attachment != nil && req.Attachment.DataBase64 != "" {
		if txt := extractAttachmentText(req.Attachment); txt != "" {
			userContent = fmt.Sprintf("%s\n\nAttached file (%s):\n```\n%s\n```", req.Question, req.Attachment.FileName, txt)
		} else if strings.HasPrefix(req.Attachment.MimeType, "image/") {
			dataURI := fmt.Sprintf("data:%s;base64,%s", req.Attachment.MimeType, req.Attachment.DataBase64)
			userContent = []map[string]any{
				{"type": "text", "text": req.Question},
				{"type": "image_url", "image_url": map[string]string{"url": dataURI}},
			}
		} else {
			userContent = fmt.Sprintf("%s\n\n(User attached binary file '%s' of type '%s'. Explain if PDF/image needs Gemini Cloud mode or text export.)",
				req.Question, req.Attachment.FileName, req.Attachment.MimeType)
		}
	}
	messages = append(messages, map[string]any{"role": "user", "content": userContent})

	payload := map[string]any{
		"model":                model,
		"messages":             messages,
		"temperature":          0.4,
		"max_tokens":           1024,
		"chat_template_kwargs": map[string]any{"enable_thinking": false},
	}
	body, _ := json.Marshal(payload)
	client := &http.Client{Timeout: 120 * time.Second}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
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
	content := thinkBlockRe.ReplaceAllString(parsed.Choices[0].Message.Content, "")
	return strings.TrimSpace(content), nil
}

func discoverAIStudioFlashModel(ctx context.Context, apiKey string) string {
	client := &http.Client{Timeout: 8 * time.Second}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://generativelanguage.googleapis.com/v1beta/models", nil)
	if err != nil {
		return ""
	}
	httpReq.Header.Set("x-goog-api-key", apiKey)
	resp, err := client.Do(httpReq)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	var list struct {
		Models []struct {
			Name                       string   `json:"name"`
			SupportedGenerationMethods []string `json:"supportedGenerationMethods"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return ""
	}
	var best string
	for _, m := range list.Models {
		supportsGen := false
		for _, meth := range m.SupportedGenerationMethods {
			if meth == "generateContent" {
				supportsGen = true
				break
			}
		}
		if !supportsGen {
			continue
		}
		id := strings.TrimPrefix(m.Name, "models/")
		low := strings.ToLower(id)
		if strings.Contains(low, "gemini") && strings.Contains(low, "flash") && !strings.Contains(low, "tts") && !strings.Contains(low, "image") && !strings.Contains(low, "audio") {
			best = id
		}
	}
	return best
}

func askGeminiMultimodal(ctx context.Context, apiKey, sysCtx string, req ChatRequest) (string, string, error) {
	var hist strings.Builder
	for _, turn := range req.History {
		fmt.Fprintf(&hist, "%s: %s\n", strings.ToUpper(turn.Role), turn.Content)
	}
	prompt := fmt.Sprintf("You are JN AI, a smart general-purpose, document & PDF editing, Excel, IT repair, and cybersecurity assistant.\n%s\nReply clearly in the user's language.\n\nOptional PC Context:\n%s\nConversation so far:\n%s\nUSER: %s",
		buildRealTimeClockAndPDFRule(), sysCtx, hist.String(), req.Question)
	if req.WebSearch {
		if webCtx := fetchFreeWebSnippets(req.Question); webCtx != "" {
			prompt += "\n\nLive Web Search Results:\n" + webCtx
		}
	}

	parts := []map[string]any{{"text": prompt}}
	if req.Attachment != nil && req.Attachment.DataBase64 != "" {
		if txt := extractAttachmentText(req.Attachment); txt != "" {
			parts = append(parts, map[string]any{
				"text": fmt.Sprintf("Attached file '%s':\n%s", req.Attachment.FileName, txt),
			})
		} else if req.Attachment.MimeType != "" {
			parts = append(parts, map[string]any{
				"inline_data": map[string]string{
					"mime_type": req.Attachment.MimeType,
					"data":      req.Attachment.DataBase64,
				},
			})
		}
	}

	payload := map[string]any{"contents": []map[string]any{{"role": "user", "parts": parts}}}
	body, _ := json.Marshal(payload)

	candidates := []string{
		"gemini-2.5-flash-lite",
		"gemini-3.5-flash-lite",
		"gemini-3.8-flash",
		"gemini-3-flash-preview",
		"gemini-2.5-flash",
	}
	if req.Model != "" {
		candidates = append([]string{req.Model}, candidates...)
	}

	callEndpoint := func(useVertex bool, modelID string) (string, int, string, error) {
		endpoint := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent", modelID)
		if useVertex {
			endpoint = fmt.Sprintf("https://aiplatform.googleapis.com/v1/publishers/google/models/%s:generateContent?key=%s", modelID, url.QueryEscape(apiKey))
		}
		client := &http.Client{Timeout: 45 * time.Second}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return "", 0, "", err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if !useVertex {
			httpReq.Header.Set("x-goog-api-key", apiKey)
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			return "", 0, "", err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", resp.StatusCode, strings.TrimSpace(string(raw)), fmt.Errorf("HTTP %d", resp.StatusCode)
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
			return "", resp.StatusCode, string(raw), fmt.Errorf("empty Gemini response")
		}
		return strings.TrimSpace(parsed.Candidates[0].Content.Parts[0].Text), resp.StatusCode, "", nil
	}

	// 1. Try dynamic discovery on generativelanguage.googleapis.com first if available
	if discovered := discoverAIStudioFlashModel(ctx, apiKey); discovered != "" {
		if ans, _, _, err := callEndpoint(false, discovered); err == nil {
			return ans, "Google Gemini (" + discovered + ")", nil
		}
	}

	// 2. Try static active Gemini Flash candidates on generativelanguage.googleapis.com
	var lastStatus int
	var lastErrBody string
	for _, modelID := range candidates {
		ans, status, errBody, err := callEndpoint(false, modelID)
		if err == nil {
			return ans, "Google Gemini (" + modelID + ")", nil
		}
		lastStatus = status
		lastErrBody = errBody
		if status != 404 {
			break
		}
	}

	// 3. Fallback to Vertex AI Express Mode if generativelanguage rejected an AQ. key
	if strings.HasPrefix(apiKey, "AQ.") {
		for _, modelID := range candidates {
			ans, status, errBody, err := callEndpoint(true, modelID)
			if err == nil {
				return ans, "Google Vertex AI (" + modelID + ")", nil
			}
			lastStatus = status
			lastErrBody = errBody
			if status != 404 {
				break
			}
		}
	}

	return "", "", fmt.Errorf("Gemini API error (HTTP %d): %s", lastStatus, lastErrBody)
}

func discoverOpenAIModel(ctx context.Context, apiKey string) string {
	client := &http.Client{Timeout: 8 * time.Second}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.openai.com/v1/models", nil)
	if err != nil {
		return ""
	}
	httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := client.Do(httpReq)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return ""
	}
	for _, m := range list.Data {
		low := strings.ToLower(m.ID)
		if strings.HasPrefix(low, "gpt-") && strings.Contains(low, "mini") && !strings.Contains(low, "audio") && !strings.Contains(low, "realtime") && !strings.Contains(low, "tts") {
			return m.ID
		}
	}
	return ""
}

func askOpenAICloud(ctx context.Context, apiKey, sysCtx string, req ChatRequest) (string, string, error) {
	systemMsg := fmt.Sprintf(
		"You are JN AI, a cybersecurity, document & PDF editing, Windows/macOS IT repair, Excel, and general assistant.\n%s\nReply clearly in the user's language.\n\nOptional PC Context:\n%s",
		buildRealTimeClockAndPDFRule(), sysCtx,
	)
	if req.WebSearch {
		if webCtx := fetchFreeWebSnippets(req.Question); webCtx != "" {
			systemMsg += "\n\nLive Web Search Context:\n" + webCtx
		}
	}

	messages := []map[string]any{{"role": "system", "content": systemMsg}}
	for _, turn := range req.History {
		if turn.Role == "user" || turn.Role == "assistant" {
			messages = append(messages, map[string]any{"role": turn.Role, "content": turn.Content})
		}
	}

	var userContent any = req.Question
	if req.Attachment != nil && req.Attachment.DataBase64 != "" {
		if txt := extractAttachmentText(req.Attachment); txt != "" {
			userContent = fmt.Sprintf("%s\n\nAttached file (%s):\n```\n%s\n```", req.Question, req.Attachment.FileName, txt)
		} else if strings.HasPrefix(req.Attachment.MimeType, "image/") {
			userContent = []map[string]any{
				{"type": "text", "text": req.Question},
				{"type": "image_url", "image_url": map[string]string{
					"url": fmt.Sprintf("data:%s;base64,%s", req.Attachment.MimeType, req.Attachment.DataBase64),
				}},
			}
		}
	}
	messages = append(messages, map[string]any{"role": "user", "content": userContent})

	candidates := []string{"gpt-4.1-mini", "gpt-4o-mini", "gpt-5-mini", "gpt-4o"}
	if req.Model != "" {
		candidates = append([]string{req.Model}, candidates...)
	}

	callOpenAI := func(modelID string) (string, int, string, error) {
		body, _ := json.Marshal(map[string]any{
			"model":    modelID,
			"messages": messages,
		})
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.openai.com/v1/chat/completions", bytes.NewReader(body))
		if err != nil {
			return "", 0, "", err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)

		client := &http.Client{Timeout: 60 * time.Second}
		resp, err := client.Do(httpReq)
		if err != nil {
			return "", 0, "", err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", resp.StatusCode, strings.TrimSpace(string(raw)), fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		var parsed struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Choices) == 0 {
			return "", resp.StatusCode, string(raw), fmt.Errorf("empty OpenAI response")
		}
		return strings.TrimSpace(parsed.Choices[0].Message.Content), resp.StatusCode, "", nil
	}

	var lastStatus int
	var lastErrBody string
	for _, m := range candidates {
		ans, status, errBody, err := callOpenAI(m)
		if err == nil {
			return ans, "OpenAI (" + m + ")", nil
		}
		lastStatus = status
		lastErrBody = errBody
		if status != 404 {
			break
		}
	}
	if lastStatus == 404 {
		if discovered := discoverOpenAIModel(ctx, apiKey); discovered != "" {
			if ans, _, _, err := callOpenAI(discovered); err == nil {
				return ans, "OpenAI (" + discovered + ")", nil
			}
		}
	}
	return "", "", fmt.Errorf("OpenAI API error (HTTP %d): %s", lastStatus, lastErrBody)
}

func discoverClaudeModel(ctx context.Context, apiKey string) string {
	client := &http.Client{Timeout: 8 * time.Second}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.anthropic.com/v1/models", nil)
	if err != nil {
		return ""
	}
	httpReq.Header.Set("x-api-key", apiKey)
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	resp, err := client.Do(httpReq)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return ""
	}
	for _, m := range list.Data {
		if strings.Contains(strings.ToLower(m.ID), "sonnet") {
			return m.ID
		}
	}
	if len(list.Data) > 0 {
		return list.Data[0].ID
	}
	return ""
}

func askClaudeCloud(ctx context.Context, apiKey, sysCtx string, req ChatRequest) (string, string, error) {
	systemMsg := fmt.Sprintf(
		"You are JN AI, a cybersecurity, document & PDF editing, Windows/macOS IT repair, Excel, and general assistant.\n%s\nReply clearly in the user's language.\n\nOptional PC Context:\n%s",
		buildRealTimeClockAndPDFRule(), sysCtx,
	)
	if req.WebSearch {
		if webCtx := fetchFreeWebSnippets(req.Question); webCtx != "" {
			systemMsg += "\n\nLive Web Search Context:\n" + webCtx
		}
	}

	messages := []map[string]any{}
	for _, turn := range req.History {
		if turn.Role == "user" || turn.Role == "assistant" {
			messages = append(messages, map[string]any{"role": turn.Role, "content": turn.Content})
		}
	}

	var userContent any = req.Question
	if req.Attachment != nil && req.Attachment.DataBase64 != "" {
		if txt := extractAttachmentText(req.Attachment); txt != "" {
			userContent = fmt.Sprintf("%s\n\nAttached file (%s):\n```\n%s\n```", req.Question, req.Attachment.FileName, txt)
		} else if strings.HasPrefix(req.Attachment.MimeType, "image/") {
			userContent = []map[string]any{
				{
					"type": "image",
					"source": map[string]string{
						"type":       "base64",
						"media_type": req.Attachment.MimeType,
						"data":       req.Attachment.DataBase64,
					},
				},
				{"type": "text", "text": req.Question},
			}
		} else if req.Attachment.MimeType == "application/pdf" {
			userContent = []map[string]any{
				{
					"type": "document",
					"source": map[string]string{
						"type":       "base64",
						"media_type": "application/pdf",
						"data":       req.Attachment.DataBase64,
					},
				},
				{"type": "text", "text": req.Question},
			}
		}
	}
	messages = append(messages, map[string]any{"role": "user", "content": userContent})

	candidates := []string{"claude-sonnet-4-5", "claude-sonnet-4-0", "claude-3-7-sonnet-latest", "claude-3-5-sonnet-latest", "claude-3-5-haiku-latest"}
	if req.Model != "" {
		candidates = append([]string{req.Model}, candidates...)
	}

	callClaude := func(modelID string) (string, int, string, error) {
		body, _ := json.Marshal(map[string]any{
			"model":      modelID,
			"max_tokens": 1024,
			"system":     systemMsg,
			"messages":   messages,
		})
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewReader(body))
		if err != nil {
			return "", 0, "", err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("x-api-key", apiKey)
		httpReq.Header.Set("anthropic-version", "2023-06-01")

		client := &http.Client{Timeout: 60 * time.Second}
		resp, err := client.Do(httpReq)
		if err != nil {
			return "", 0, "", err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", resp.StatusCode, strings.TrimSpace(string(raw)), fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		var parsed struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Content) == 0 {
			return "", resp.StatusCode, string(raw), fmt.Errorf("empty Claude response")
		}
		return strings.TrimSpace(parsed.Content[0].Text), resp.StatusCode, "", nil
	}

	var lastStatus int
	var lastErrBody string
	for _, m := range candidates {
		ans, status, errBody, err := callClaude(m)
		if err == nil {
			return ans, "Anthropic Claude (" + m + ")", nil
		}
		lastStatus = status
		lastErrBody = errBody
		if status != 404 {
			break
		}
	}
	if lastStatus == 404 {
		if discovered := discoverClaudeModel(ctx, apiKey); discovered != "" {
			if ans, _, _, err := callClaude(discovered); err == nil {
				return ans, "Anthropic Claude (" + discovered + ")", nil
			}
		}
	}
	return "", "", fmt.Errorf("Claude API error (HTTP %d): %s", lastStatus, lastErrBody)
}

func offlineAssistantAnswer(req ChatRequest, rep *TriageReport) string {
	info := portableLLMInfo()
	if info["status"] == "starting" {
		return fmt.Sprintf("Your local AI model (%s) is still loading into memory (takes ~15-25 seconds on first start). Please send your message again in a few seconds!", info["model"])
	}
	if hint := explainKnownError(req.Question, 0); hint != "" {
		return "Known Windows Error Analysis:\n" + hint
	}
	return "AI Setup Needed: launch JN AI via your portal's 1-line command for instant free Meta Llama 3.1 Cloud AI, click '⬇ Download Local Llama' above to install Llama 3.2 locally, or paste a Gemini / OpenAI / Claude API key."
}
