package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const defaultCloudPortalURL = "https://ai.jeannevesit.com"

type CloudStatus struct {
	Connected bool   `json:"connected"`
	URL       string `json:"url"`
	LastSync  string `json:"last_sync,omitempty"`
	LastError string `json:"last_error,omitempty"`
	JobsRun   int    `json:"jobs_run"`
}

type cloudJob struct {
	ID       string `json:"id"`
	Host     string `json:"host"`
	Kind     string `json:"kind"` // "rescan" | "remediate"
	ActionID string `json:"action_id"`
	Title    string `json:"title"`
}

var (
	cloudMu     sync.Mutex
	cloudState  = CloudStatus{URL: defaultCloudPortalURL}
	cloudToken  string
	cloudCancel context.CancelFunc
	cloudHTTP   = &http.Client{Timeout: 20 * time.Second}
)

func getCloudStatus() CloudStatus {
	cloudMu.Lock()
	defer cloudMu.Unlock()
	return cloudState
}

func getCloudCredentials() (string, string, bool) {
	cloudMu.Lock()
	defer cloudMu.Unlock()
	return cloudState.URL, cloudToken, cloudState.Connected && cloudToken != ""
}

func askJNCloudLlama(ctx context.Context, sysCtx string, req ChatRequest) (string, string, error) {
	baseURL, token, linked := getCloudCredentials()
	if baseURL == "" {
		baseURL = defaultCloudPortalURL
	}

	systemMsg := "You are JN AI (PC & Mac Fix), a helpful defensive cybersecurity, document & PDF editing, PC/Mac troubleshooting, Excel, and general assistant.\n" + buildRealTimeClockAndPDFRule() + "\nReply in the same language the user writes in. Be accurate, clear, concise, and strictly defensive.\n\nCurrent Machine Triage Context:\n" + sysCtx
	if req.WebSearch {
		if snippets := fetchFreeWebSnippets(req.Question); snippets != "" {
			systemMsg += "\n\nLive Web Search Results:\n" + snippets
		}
	}

	msgs := []map[string]string{{"role": "system", "content": systemMsg}}
	for _, h := range req.History {
		if h.Role == "user" || h.Role == "assistant" {
			msgs = append(msgs, map[string]string{"role": h.Role, "content": h.Content})
		}
	}

	userText := req.Question
	var imageDataURL string
	if req.Attachment != nil && req.Attachment.DataBase64 != "" {
		if strings.HasPrefix(req.Attachment.MimeType, "image/") {
			imageDataURL = "data:" + req.Attachment.MimeType + ";base64," + req.Attachment.DataBase64
		} else if txt := extractAttachmentText(req.Attachment); txt != "" {
			userText += fmt.Sprintf("\n\n[Attached file: %s]\n%s", req.Attachment.FileName, txt)
		}
	}
	msgs = append(msgs, map[string]string{"role": "user", "content": userText})

	modelKey := "cf_llama33"
	if strings.HasPrefix(req.Mode, "cf_") {
		modelKey = req.Mode
	}
	payloadMap := map[string]any{"messages": msgs, "model_key": modelKey}
	if imageDataURL != "" {
		payloadMap["image_data_url"] = imageDataURL
	}
	body, _ := json.Marshal(payloadMap)

	endpoint := baseURL + "/api/public/ai"
	if linked && token != "" {
		endpoint = baseURL + "/api/agent/ai"
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-JN-Client", "PC-Mac-Fix-Desktop/2.0")
	if linked && token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}

	aiClient := &http.Client{Timeout: 45 * time.Second}
	resp, err := aiClient.Do(httpReq)
	if err != nil {
		return "", "", fmt.Errorf("could not reach JN Cloud AI: %w", err)
	}
	defer resp.Body.Close()

	var parsed struct {
		OK     bool   `json:"ok"`
		Model  string `json:"model"`
		Answer string `json:"answer"`
		Error  string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&parsed); err != nil {
		return "", "", fmt.Errorf("invalid response from JN Cloud AI (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode >= 300 || !parsed.OK || strings.TrimSpace(parsed.Answer) == "" {
		if parsed.Error != "" {
			return "", "", fmt.Errorf("%s", parsed.Error)
		}
		return "", "", fmt.Errorf("JN Cloud AI returned HTTP %d", resp.StatusCode)
	}
	label := parsed.Model
	if label == "" {
		label = "JN Cloud AI (Meta Llama 3.3 70B)"
	}
	return strings.TrimSpace(parsed.Answer), label, nil
}

func askJNCloudImage(ctx context.Context, prompt, imageDataURL string) (string, string, error) {
	baseURL, _, _ := getCloudCredentials()
	if baseURL == "" {
		baseURL = defaultCloudPortalURL
	}
	payloadMap := map[string]any{
		"prompt":         prompt,
		"image_data_url": imageDataURL,
	}
	body, _ := json.Marshal(payloadMap)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/public/ai/image", bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-JN-Client", "PC-Mac-Fix-Desktop/2.1")

	aiClient := &http.Client{Timeout: 65 * time.Second}
	resp, err := aiClient.Do(httpReq)
	if err != nil {
		return "", "", fmt.Errorf("could not reach JN Cloud Image AI: %w", err)
	}
	defer resp.Body.Close()

	var parsed struct {
		OK           bool   `json:"ok"`
		Model        string `json:"model"`
		ImageDataURL string `json:"image_data_url"`
		Error        string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10*1024*1024)).Decode(&parsed); err != nil {
		return "", "", fmt.Errorf("invalid image response from JN Cloud AI (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode >= 300 || !parsed.OK || strings.TrimSpace(parsed.ImageDataURL) == "" {
		if parsed.Error != "" {
			return "", "", fmt.Errorf("%s", parsed.Error)
		}
		return "", "", fmt.Errorf("JN Cloud Image AI returned HTTP %d", resp.StatusCode)
	}
	return parsed.ImageDataURL, parsed.Model, nil
}

func validateCloudURL(raw string) (string, error) {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if u == "" {
		u = defaultCloudPortalURL
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid portal URL")
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && (strings.HasPrefix(parsed.Host, "127.0.0.1") || strings.HasPrefix(parsed.Host, "localhost"))) {
		return "", fmt.Errorf("portal URL must use https://")
	}
	return u, nil
}

func connectCloud(rawURL, token string) (CloudStatus, error) {
	cleanURL, err := validateCloudURL(rawURL)
	if err != nil {
		return getCloudStatus(), err
	}
	cleanToken := strings.TrimSpace(token)
	if cleanToken == "" {
		return getCloudStatus(), fmt.Errorf("Cloud Sync Key is required")
	}

	// Ensure we have a real scan report before registering with the fleet
	stateMu.RLock()
	rep := latestReport
	hist := append([]ActionResult(nil), auditHistory...)
	stateMu.RUnlock()
	if rep == nil {
		rep = runFullTriage()
		stateMu.RLock()
		hist = append([]ActionResult(nil), auditHistory...)
		stateMu.RUnlock()
	}

	// Verify credentials immediately by uploading the current triage report
	if err := pushReportToCloud(context.Background(), cleanURL, cleanToken, rep, hist); err != nil {
		cloudMu.Lock()
		cloudState.Connected = false
		cloudState.URL = cleanURL
		cloudState.LastError = err.Error()
		st := cloudState
		cloudMu.Unlock()
		return st, err
	}

	cloudMu.Lock()
	if cloudCancel != nil {
		cloudCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cloudCancel = cancel
	cloudToken = cleanToken
	cloudState.Connected = true
	cloudState.URL = cleanURL
	cloudState.LastSync = time.Now().UTC().Format(time.RFC3339)
	cloudState.LastError = ""
	st := cloudState
	cloudMu.Unlock()

	go cloudPollLoop(ctx, cleanURL, cleanToken)
	return st, nil
}

func disconnectCloud() CloudStatus {
	cloudMu.Lock()
	defer cloudMu.Unlock()
	if cloudCancel != nil {
		cloudCancel()
		cloudCancel = nil
	}
	cloudToken = ""
	cloudState.Connected = false
	cloudState.LastError = ""
	return cloudState
}

func syncReportToCloudAsync(rep *TriageReport) {
	if rep == nil {
		return
	}
	cloudMu.Lock()
	connected := cloudState.Connected
	u := cloudState.URL
	tok := cloudToken
	cloudMu.Unlock()
	if !connected || tok == "" || u == "" {
		return
	}
	go func() {
		stateMu.RLock()
		hist := append([]ActionResult(nil), auditHistory...)
		stateMu.RUnlock()
		if err := pushReportToCloud(context.Background(), u, tok, rep, hist); err != nil {
			cloudMu.Lock()
			cloudState.LastError = err.Error()
			cloudMu.Unlock()
			return
		}
		cloudMu.Lock()
		cloudState.LastSync = time.Now().UTC().Format(time.RFC3339)
		cloudState.LastError = ""
		cloudMu.Unlock()
	}()
}

func pushReportToCloud(ctx context.Context, baseURL, token string, rep *TriageReport, hist []ActionResult) error {
	payload, err := json.Marshal(map[string]any{
		"report":  rep,
		"history": hist,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/agent/report", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := cloudHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach cloud portal: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return fmt.Errorf("invalid Cloud Sync Key (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("cloud portal returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func postJobResultToCloud(ctx context.Context, baseURL, token, host, jobID string, success bool, output, errHint string) {
	payload, _ := json.Marshal(map[string]any{
		"host":       host,
		"job_id":     jobID,
		"success":    success,
		"output":     output,
		"error_hint": errHint,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/agent/job-result", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := cloudHTTP.Do(req)
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func cloudPollLoop(ctx context.Context, baseURL, token string) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pollAndExecuteCloudJobs(ctx, baseURL, token)
		}
	}
}

func pollAndExecuteCloudJobs(ctx context.Context, baseURL, token string) {
	stateMu.RLock()
	rep := latestReport
	stateMu.RUnlock()

	host := ""
	if rep != nil {
		host = rep.Hostname
	}
	if host == "" {
		host, _ = os.Hostname()
	}
	if host == "" {
		return
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/agent/jobs?host="+url.QueryEscape(host), nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := cloudHTTP.Do(req)
	if err != nil {
		cloudMu.Lock()
		cloudState.LastError = err.Error()
		cloudMu.Unlock()
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		cloudMu.Lock()
		cloudState.LastError = fmt.Sprintf("poll HTTP %d", resp.StatusCode)
		cloudMu.Unlock()
		return
	}

	var data struct {
		Host string     `json:"host"`
		Jobs []cloudJob `json:"jobs"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&data); err != nil {
		return
	}

	cloudMu.Lock()
	cloudState.LastError = ""
	cloudMu.Unlock()

	for _, job := range data.Jobs {
		if ctx.Err() != nil {
			return
		}
		fmt.Printf("[JN AI Cloud] Running approved remote job: %s (%s)\n", job.Title, job.Kind)

		switch job.Kind {
		case "rescan":
			fresh := runFullTriage()
			stateMu.RLock()
			hist := append([]ActionResult(nil), auditHistory...)
			stateMu.RUnlock()
			_ = pushReportToCloud(ctx, baseURL, token, fresh, hist)
			postJobResultToCloud(ctx, baseURL, token, host, job.ID, true,
				fmt.Sprintf("Full scan completed. Health Score: %d/100 (%d findings, %d outdated apps).", fresh.HealthScore, len(fresh.Findings), len(fresh.OutdatedApps)), "")

		case "remediate":
			stateMu.RLock()
			action, ok := allowedActions[job.ActionID]
			stateMu.RUnlock()
			if !ok {
				postJobResultToCloud(ctx, baseURL, token, host, job.ID, false,
					"Rejected: requested action_id is not in this machine's local scan allowlist.", "Queue a fresh scan first.")
				continue
			}
			res := executeAllowlistedAction(action)
			postJobResultToCloud(ctx, baseURL, token, host, job.ID, res.Success, res.Output, res.ErrorHint)

			// Automatically refresh scan and push updated posture to the cloud dashboard
			fresh := runFullTriage()
			stateMu.RLock()
			hist := append([]ActionResult(nil), auditHistory...)
			stateMu.RUnlock()
			_ = pushReportToCloud(ctx, baseURL, token, fresh, hist)

		default:
			postJobResultToCloud(ctx, baseURL, token, host, job.ID, false, "Rejected unsupported job kind.", "")
		}

		cloudMu.Lock()
		cloudState.JobsRun++
		cloudState.LastSync = time.Now().UTC().Format(time.RFC3339)
		cloudMu.Unlock()
	}
}
