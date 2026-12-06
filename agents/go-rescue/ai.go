package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type ChatAttachment struct {
	FileName   string `json:"file_name"`
	MimeType   string `json:"mime_type"`
	DataBase64 string `json:"data_base64"`
}

type ChatRequest struct {
	Question   string          `json:"question"`
	Mode       string          `json:"mode"` // auto | offline | local_llm | gemini
	GeminiKey  string          `json:"gemini_key"`
	LocalURL   string          `json:"local_url"`
	Model      string          `json:"model"`
	Attachment *ChatAttachment `json:"attachment,omitempty"`
}

func detectLocalLLM() string {
	client := &http.Client{Timeout: 650 * time.Millisecond}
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

func buildSystemContext(rep *TriageReport) string {
	if rep == nil {
		return "No system scan has been run yet on this PC."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s (%s/%s, Admin=%v, HealthScore=%d/100, Internet=%v).\n",
		rep.Hostname, rep.OS, rep.Arch, rep.IsAdmin, rep.HealthScore, rep.InternetOnline)
	fmt.Fprintf(&b, "Network: LocalIP=%s, Gateway=%s, Profile=%s, LAN Devices=%d, Risky Ports=%d.\n",
		rep.Network.LocalIP, rep.Network.Gateway, rep.Network.NetworkType, len(rep.Network.LanDevices), len(rep.Network.ListeningRisk))
	fmt.Fprintf(&b, "Findings (%d):\n", len(rep.Findings))
	for i, f := range rep.Findings {
		if i >= 20 {
			break
		}
		fmt.Fprintf(&b, "- [%s] %s (%s): %s\n", strings.ToUpper(f.Severity), f.Title, f.Category, f.Description)
	}
	return b.String()
}

func extractAttachmentText(att *ChatAttachment) string {
	if att == nil || att.DataBase64 == "" {
		return ""
	}
	if strings.HasPrefix(att.MimeType, "text/") ||
		strings.HasSuffix(strings.ToLower(att.FileName), ".log") ||
		strings.HasSuffix(strings.ToLower(att.FileName), ".csv") ||
		strings.HasSuffix(strings.ToLower(att.FileName), ".json") ||
		strings.HasSuffix(strings.ToLower(att.FileName), ".txt") {
		raw, err := base64.StdEncoding.DecodeString(att.DataBase64)
		if err == nil {
			txt := string(raw)
			if len(txt) > 8000 {
				txt = txt[:8000] + "\n...[truncated]"
			}
			return txt
		}
	}
	return ""
}

func askLocalOpenAICompat(baseURL, model, sysCtx string, req ChatRequest) (string, error) {
	systemMsg := "You are JN Rescue AI, a Windows/macOS security, IT troubleshooting, and Excel assistant from Jean Neves's portable JN Cyber Labs toolkit. Reply clearly in the user's language.\n\nCurrent PC Context:\n" + sysCtx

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
			userContent = fmt.Sprintf("%s\n\n(Note: User attached binary file '%s' of type '%s'. If you cannot read PDFs locally, suggest Gemini Cloud mode.)",
				req.Question, req.Attachment.FileName, req.Attachment.MimeType)
		}
	}

	payload := map[string]any{
		"model": model,
		"messages": []map[string]any{
			{"role": "system", "content": systemMsg},
			{"role": "user", "content": userContent},
		},
		"temperature": 0.3,
	}
	body, _ := json.Marshal(payload)
	client := &http.Client{Timeout: 60 * time.Second}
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

func askGeminiMultimodal(apiKey, sysCtx string, req ChatRequest) (string, error) {
	url := "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=" + apiKey
	prompt := "You are JN Rescue AI, a portable Windows/macOS cybersecurity, IT repair, and Excel expert by Jean Neves. Reply clearly in the user's language with concrete step-by-step solutions.\n\nCurrent PC Diagnostic Context:\n" + sysCtx + "\n\nUser Question:\n" + req.Question

	parts := []map[string]any{{"text": prompt}}
	if req.Attachment != nil && req.Attachment.DataBase64 != "" {
		if txt := extractAttachmentText(req.Attachment); txt != "" {
			parts = append(parts, map[string]any{
				"text": fmt.Sprintf("Attached file '%s':\n%s", req.Attachment.FileName, txt),
			})
		} else if req.Attachment.MimeType != "" {
			// Gemini 2.5 Flash natively understands PNG, JPG, WEBP, PDF, audio, etc.!
			parts = append(parts, map[string]any{
				"inline_data": map[string]string{
					"mime_type": req.Attachment.MimeType,
					"data":      req.Attachment.DataBase64,
				},
			})
		}
	}

	payload := map[string]any{
		"contents": []map[string]any{
			{"parts": parts},
		},
	}
	body, _ := json.Marshal(payload)
	client := &http.Client{Timeout: 45 * time.Second}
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

func offlineAssistantAnswer(req ChatRequest, rep *TriageReport) string {
	// Check if user is asking about a known Windows error code
	if hint := explainKnownError(req.Question, 0); hint != "" {
		return "Known Windows Error Analysis (Offline Knowledge Base):\n" + hint +
			"\n\nTip: Paste a Gemini API key above (when online) or start LM Studio / Ollama locally for deeper multi-step troubleshooting."
	}

	if req.Attachment != nil && req.Attachment.FileName != "" {
		if txt := extractAttachmentText(req.Attachment); txt != "" {
			lines := strings.Split(txt, "\n")
			errLines := []string{}
			for _, l := range lines {
				low := strings.ToLower(l)
				if strings.Contains(low, "error") || strings.Contains(low, "fail") || strings.Contains(low, "denied") || strings.Contains(low, "exception") {
					errLines = append(errLines, strings.TrimSpace(l))
					if len(errLines) >= 6 {
						break
					}
				}
			}
			if len(errLines) > 0 {
				return fmt.Sprintf("Offline Log Inspection (%s — %d lines):\nKey error lines found:\n- %s",
					req.Attachment.FileName, len(lines), strings.Join(errLines, "\n- "))
			}
			return fmt.Sprintf("Read text file '%s' (%d lines). Connect a local LLM (LM Studio / Ollama) or Gemini API key above for deep conversational analysis of this file.", req.Attachment.FileName, len(lines))
		}
		return fmt.Sprintf("Attachment '%s' (%s) received! To interpret images (screenshots/Excel) or PDFs, enter a Gemini API key (Gemini 2.5 Flash reads images & PDFs natively) or connect a local vision model in LM Studio / Ollama.",
			req.Attachment.FileName, req.Attachment.MimeType)
	}

	if rep == nil {
		return "Run 'Run Full Scan' first so I can inspect this machine's security posture, network exposure, cleanup junk, and startup items."
	}

	critHigh := 0
	for _, f := range rep.Findings {
		if f.Severity == "critical" || f.Severity == "high" {
			critHigh++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Offline Diagnostic Summary for %s (Health Score: %d/100):\n", rep.Hostname, rep.HealthScore)
	fmt.Fprintf(&b, "- Findings: %d (%d Critical/High)\n- Cleanup Recoverable: %.1f MB\n- Home Network: %d LAN device(s), %d risky open port(s)\n- Outdated Apps: %d\n\n",
		len(rep.Findings), critHigh, rep.Cleanup.TotalMB, len(rep.Network.LanDevices), len(rep.Network.ListeningRisk), len(rep.OutdatedApps))
	if len(rep.Findings) > 0 {
		b.WriteString("Recommended Next Steps:\n")
		for i, f := range rep.Findings {
			if i >= 5 {
				break
			}
			fmt.Fprintf(&b, "%d. [%s] %s -> %s\n", i+1, strings.ToUpper(f.Severity), f.Title, f.Recommendation)
		}
	}
	return b.String()
}
