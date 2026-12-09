package panel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// V3Client communicates with the new Go Xboard /api/v3/agent/* control plane.
type V3Client struct {
	BaseURL         string
	Token           string
	AgentInstanceID string
	HTTP            *http.Client
}

func NewV3Client(baseURL, token, instanceID string) *V3Client {
	return &V3Client{
		BaseURL:         strings.TrimRight(baseURL, "/"),
		Token:           token,
		AgentInstanceID: instanceID,
		HTTP:            &http.Client{Timeout: 30 * time.Second},
	}
}

type V3BootstrapRequest struct {
	OS            string   `json:"os"`
	Arch          string   `json:"arch"`
	Hostname      string   `json:"hostname"`
	AgentVersion  string   `json:"agent_version"`
	MihomoVersion string   `json:"mihomo_version"`
	MihomoVariant string   `json:"mihomo_variant"`
	MihomoSHA256  string   `json:"mihomo_sha256"`
	Capabilities  []string `json:"capabilities"`
}

type V3KernelDirective struct {
	ID          uint   `json:"id"`
	Version     string `json:"version"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Variant     string `json:"variant"`
	SHA256      string `json:"sha256"`
	FileSize    int64  `json:"file_size"`
	DownloadURL string `json:"download_url"`
}

type V3UpdateDirective struct {
	RequestID string `json:"request_id"`
	Version   string `json:"version"`
	Repo      string `json:"repo"`
}

type V3BootstrapResponse struct {
	MachineID    uint               `json:"machine_id"`
	MachineName  string             `json:"machine_name"`
	WSEnabled    bool               `json:"ws_enabled"`
	WSURL        string             `json:"ws_url"`
	PushInterval int                `json:"push_interval"`
	PullInterval int                `json:"pull_interval"`
	Nodes        []V3NodeSummary    `json:"nodes"`
	Update       *V3UpdateDirective `json:"update,omitempty"`
	KernelBinary *V3KernelDirective `json:"kernel_binary,omitempty"`
}

type V3NodeSummary struct {
	ID            uint   `json:"id"`
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`
	Status        string `json:"status"`
	ConfigVersion int64  `json:"config_version"`
}

func (c *V3Client) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("X-Agent-Instance-ID", c.AgentInstanceID)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("v3 api %s %s: status %d: %s", method, path, resp.StatusCode, string(msg))
	}
	if respOut != nil {
		return json.NewDecoder(resp.Body).Decode(respOut)
	}
	return nil
}

func (c *V3Client) Bootstrap(ctx context.Context, req V3BootstrapRequest) (*V3BootstrapResponse, error) {
	if req.OS == "" {
		req.OS = runtime.GOOS
	}
	if req.Arch == "" {
		req.Arch = runtime.GOARCH
	}
	var out V3BootstrapResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v3/agent/bootstrap", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *V3Client) ReportKernelStatus(ctx context.Context, status, message, version, sha, variant string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v3/agent/kernel/status", map[string]any{
		"status":         status,
		"message":        message,
		"mihomo_version": version,
		"mihomo_sha256":  sha,
		"mihomo_variant": variant,
	}, nil)
}

// SyncMihomoBinary downloads a host-managed Mihomo binary matching this node's OS/Arch,
// verifies its SHA256 checksum, and atomically replaces targetPath.
func (c *V3Client) SyncMihomoBinary(ctx context.Context, dir *V3KernelDirective, targetPath string) error {
	if dir == nil {
		return nil
	}
	if dir.Arch != "" && dir.Arch != runtime.GOARCH {
		return fmt.Errorf("refusing mismatched arch binary: directive=%s host=%s", dir.Arch, runtime.GOARCH)
	}
	_ = c.ReportKernelStatus(ctx, "downloading", fmt.Sprintf("downloading %s (%s/%s)", dir.Version, dir.OS, dir.Arch), "", "", dir.Variant)

	dlURL := dir.DownloadURL
	if strings.HasPrefix(dlURL, "/") {
		dlURL = c.BaseURL + dlURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("X-Agent-Instance-ID", c.AgentInstanceID)

	dlClient := &http.Client{Timeout: 5 * time.Minute}
	resp, err := dlClient.Do(req)
	if err != nil {
		_ = c.ReportKernelStatus(ctx, "failed", err.Error(), "", "", dir.Variant)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("download kernel status %d", resp.StatusCode)
		_ = c.ReportKernelStatus(ctx, "failed", err.Error(), "", "", dir.Variant)
		return err
	}

	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		return err
	}
	tmpPath := targetPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		_ = c.ReportKernelStatus(ctx, "failed", err.Error(), "", "", dir.Variant)
		return err
	}
	_ = f.Close()

	actualSHA := hex.EncodeToString(h.Sum(nil))
	if dir.SHA256 != "" && !strings.EqualFold(actualSHA, dir.SHA256) {
		_ = os.Remove(tmpPath)
		err := fmt.Errorf("sha256 mismatch: expected %s, got %s", dir.SHA256, actualSHA)
		_ = c.ReportKernelStatus(ctx, "failed", err.Error(), "", "", dir.Variant)
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		_ = c.ReportKernelStatus(ctx, "failed", err.Error(), "", "", dir.Variant)
		return err
	}

	_ = c.ReportKernelStatus(ctx, "applied", "mihomo binary updated", dir.Version, actualSHA, dir.Variant)
	return nil
}

// FileSHA256 computes the hex SHA256 digest of a local file (e.g. current mihomo binary).
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
