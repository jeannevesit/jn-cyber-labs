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

const defaultCloudPortalURL = "https://jn-ai-portal.jncyberlabs.workers.dev"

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
