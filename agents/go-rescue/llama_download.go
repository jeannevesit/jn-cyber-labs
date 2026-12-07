package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type OfflineModelSpec struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	FileName string `json:"file_name"`
	URL      string `json:"url"`
	SizeHint string `json:"size_hint"`
}

var offlineModelCatalog = []OfflineModelSpec{
	{
		ID:       "gemma3-4b",
		Label:    "★ Google Gemma 3 4B Instruct (Best Overall & Portuguese)",
		FileName: "gemma-3-4b-it-Q4_K_M.gguf",
		URL:      "https://huggingface.co/unsloth/gemma-3-4b-it-GGUF/resolve/main/gemma-3-4b-it-Q4_K_M.gguf",
		SizeHint: "~2.5 GB",
	},
	{
		ID:       "qwen3-4b",
		Label:    "Qwen 3 4B Instruct (Best for Code, IT & Excel)",
		FileName: "Qwen3-4B-Q4_K_M.gguf",
		URL:      "https://huggingface.co/unsloth/Qwen3-4B-GGUF/resolve/main/Qwen3-4B-Q4_K_M.gguf",
		SizeHint: "~2.5 GB",
	},
	{
		ID:       "llama32-3b",
		Label:    "Meta Llama 3.2 3B Instruct (Ultra-Light & Fast)",
		FileName: "Llama-3.2-3B-Instruct-Q4_K_M.gguf",
		URL:      "https://huggingface.co/bartowski/Llama-3.2-3B-Instruct-GGUF/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf",
		SizeHint: "~2.0 GB",
	},
}

func resolveOfflineModelSpec(modelID string) OfflineModelSpec {
	clean := strings.TrimSpace(strings.ToLower(modelID))
	for _, m := range offlineModelCatalog {
		if m.ID == clean {
			return m
		}
	}
	return offlineModelCatalog[0]
}

type LlamaDownloadStatus struct {
	Active       bool    `json:"active"`
	Done         bool    `json:"done"`
	Phase        string  `json:"phase"`
	Percent      int     `json:"percent"`
	DownloadedMB float64 `json:"downloaded_mb"`
	TotalMB      float64 `json:"total_mb"`
	Error        string  `json:"error,omitempty"`
	ModelID      string  `json:"model_id"`
	ModelName    string  `json:"model_name"`
}

var (
	dlMu    sync.Mutex
	dlState = LlamaDownloadStatus{
		ModelID:   offlineModelCatalog[0].ID,
		ModelName: offlineModelCatalog[0].FileName,
	}
)

func getLlamaDownloadStatus() LlamaDownloadStatus {
	dlMu.Lock()
	defer dlMu.Unlock()
	return dlState
}

func localLlamaBaseDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), "jn-ai-llm")
	}
	return filepath.Join(home, ".jn-ai")
}

func platformLlamaSubDirAndAsset() (string, string, string) {
	switch runtime.GOOS {
	case "windows":
		if runtime.GOARCH == "arm64" {
			return "win-arm64", "bin-win-cpu-arm64.zip", "llama-server.exe"
		}
		return "win-x64", "bin-win-cpu-x64.zip", "llama-server.exe"
	case "darwin":
		return "mac-arm64", "bin-macos-arm64", "llama-server"
	default:
		return "linux-x64", "bin-ubuntu-x64", "llama-server"
	}
}

func startLocalLlamaDownload(modelID string) LlamaDownloadStatus {
	spec := resolveOfflineModelSpec(modelID)
	dlMu.Lock()
	if dlState.Active {
		st := dlState
		dlMu.Unlock()
		return st
	}
	dlState = LlamaDownloadStatus{
		Active:    true,
		Done:      false,
		Phase:     "Preparing " + spec.Label + "...",
		Percent:   1,
		ModelID:   spec.ID,
		ModelName: spec.FileName,
	}
	st := dlState
	dlMu.Unlock()

	go runLocalLlamaDownload(spec)
	return st
}

func setDownloadError(msg string) {
	dlMu.Lock()
	dlState.Active = false
	dlState.Done = false
	dlState.Phase = "Download failed"
	dlState.Error = msg
	dlMu.Unlock()
}

func runLocalLlamaDownload(spec OfflineModelSpec) {
	baseDir := localLlamaBaseDir()
	subDir, assetNeedle, binName := platformLlamaSubDirAndAsset()
	binDir := filepath.Join(baseDir, "LLM", subDir)
	modelsDir := filepath.Join(baseDir, "LLM", "models")

	if err := os.MkdirAll(binDir, 0o755); err != nil {
		setDownloadError("Could not create local LLM directory: " + err.Error())
		return
	}
	if err := os.MkdirAll(modelsDir, 0o755); err != nil {
		setDownloadError("Could not create local models directory: " + err.Error())
		return
	}

	// Step 1: Download & extract llama-server runtime if not already installed
	existingBin := findFileInTree(binDir, binName)
	if existingBin == "" {
		assetURL, assetName, err := findLatestLlamaCppAsset(assetNeedle)
		if err != nil {
			setDownloadError("Could not locate llama.cpp runtime: " + err.Error())
			return
		}
		dlMu.Lock()
		dlState.Phase = "Downloading llama.cpp runtime (" + assetName + ")..."
		dlState.Percent = 3
		dlMu.Unlock()

		archivePath := filepath.Join(os.TempDir(), "jn-llama-"+assetName)
		if err := downloadFileWithProgress(assetURL, archivePath, 3, 12); err != nil {
			_ = os.Remove(archivePath)
			setDownloadError("Failed downloading llama.cpp: " + err.Error())
			return
		}
		dlMu.Lock()
		dlState.Phase = "Extracting llama-server..."
		dlState.Percent = 13
		dlMu.Unlock()

		var extErr error
		if strings.HasSuffix(strings.ToLower(assetName), ".zip") {
			extErr = extractZipFlatOrNested(archivePath, binDir)
		} else {
			extErr = extractTarGz(archivePath, binDir)
		}
		_ = os.Remove(archivePath)
		if extErr != nil {
			setDownloadError("Failed extracting llama-server: " + extErr.Error())
			return
		}
		if runtime.GOOS != "windows" {
			if found := findFileInTree(binDir, binName); found != "" {
				_ = os.Chmod(found, 0o755)
			}
		}
	}

	// Step 2: Download selected GGUF model if not already present
	modelPath := filepath.Join(modelsDir, spec.FileName)
	if st, err := os.Stat(modelPath); err != nil || st.Size() < 100*1024*1024 {
		dlMu.Lock()
		dlState.Phase = fmt.Sprintf("Downloading %s (%s)...", spec.FileName, spec.SizeHint)
		dlState.Percent = 15
		dlMu.Unlock()

		partPath := modelPath + ".part"
		if err := downloadFileWithProgress(spec.URL, partPath, 15, 96); err != nil {
			_ = os.Remove(partPath)
			setDownloadError("Failed downloading model: " + err.Error())
			return
		}
		if err := os.Rename(partPath, modelPath); err != nil {
			setDownloadError("Failed finalizing model file: " + err.Error())
			return
		}
	}

	// Ensure newly selected local model is loaded if switching models
	if entries, err := os.ReadDir(modelsDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".gguf") && !strings.EqualFold(e.Name(), spec.FileName) {
				_ = os.Remove(filepath.Join(modelsDir, e.Name()))
			}
		}
	}

	dlMu.Lock()
	dlState.Phase = "Starting local " + spec.FileName + "..."
	dlState.Percent = 98
	dlMu.Unlock()

	stopPortableUSBLLM()
	startPortableUSBLLM()

	dlMu.Lock()
	dlState.Active = false
	dlState.Done = true
	dlState.Percent = 100
	dlState.Phase = "Local AI Ready (" + spec.FileName + ")!"
	dlState.Error = ""
	dlMu.Unlock()
}

func findFileInTree(root, targetName string) string {
	var found string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return nil
		}
		if !d.IsDir() && strings.EqualFold(d.Name(), targetName) {
			found = p
		}
		return nil
	})
	return found
}

func findLatestLlamaCppAsset(needle string) (string, string, error) {
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=10", nil)
	req.Header.Set("User-Agent", "JN-AI-Agent/2.0")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("GitHub API HTTP %d", resp.StatusCode)
	}
	var releases []struct {
		Assets []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return "", "", err
	}
	for _, rel := range releases {
		for _, a := range rel.Assets {
			low := strings.ToLower(a.Name)
			if strings.Contains(low, strings.ToLower(needle)) && (strings.HasSuffix(low, ".zip") || strings.HasSuffix(low, ".tar.gz")) {
				return a.BrowserDownloadURL, a.Name, nil
			}
		}
	}
	return "", "", fmt.Errorf("no matching release asset found for %s", needle)
}

func downloadFileWithProgress(rawURL, destPath string, minPct, maxPct int) error {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "JN-AI-Agent/2.0")
	client := &http.Client{Timeout: 0}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d from download host", resp.StatusCode)
	}

	out, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer out.Close()

	total := resp.ContentLength
	buf := make([]byte, 128*1024)
	var written int64
	lastTick := time.Now()
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				return werr
			}
			written += int64(n)
			if time.Since(lastTick) > 250*time.Millisecond {
				lastTick = time.Now()
				pct := minPct
				if total > 0 {
					pct = minPct + int(float64(written)/float64(total)*float64(maxPct-minPct))
				}
				dlMu.Lock()
				dlState.Percent = pct
				dlState.DownloadedMB = float64(written) / (1024 * 1024)
				if total > 0 {
					dlState.TotalMB = float64(total) / (1024 * 1024)
				}
				dlMu.Unlock()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return nil
}

func extractZipFlatOrNested(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		cleanRel := filepath.Clean(f.Name)
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			continue
		}
		outPath := filepath.Join(destDir, cleanRel)
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		w, err := os.OpenFile(outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, f.Mode())
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(w, rc)
		w.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}

func extractTarGz(tgzPath, destDir string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		cleanRel := filepath.Clean(hdr.Name)
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			continue
		}
		outPath := filepath.Join(destDir, cleanRel)
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = os.MkdirAll(outPath, 0o755)
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode)
			if mode == 0 {
				mode = 0o644
			}
			w, err := os.OpenFile(outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(w, tr)
			w.Close()
			if copyErr != nil {
				return copyErr
			}
		case tar.TypeSymlink:
			_ = os.MkdirAll(filepath.Dir(outPath), 0o755)
			_ = os.Remove(outPath)
			_ = os.Symlink(hdr.Linkname, outPath)
		}
	}
	return nil
}
