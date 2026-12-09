package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/buildinfo"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/go-viper/mapstructure/v2"
)

var (
	trafficMapPool = sync.Pool{New: func() interface{} { return make(map[string][2]int64) }}
	aliveMapPool   = sync.Pool{New: func() interface{} { return make(map[string][]string) }}
	onlineMapPool  = sync.Pool{New: func() interface{} { return make(map[string]int) }}
)

// Client communicates with the Xboard panel API.
// When machineID > 0 the client uses machine-level authentication
// (machine_id + token) instead of the legacy (token + node_type) scheme.
type Client struct {
	baseURL    string
	token      string
	nodeID     int
	nodeType   string
	machineID  int
	httpClient *http.Client

	configETag string
	userETag   string

	v3Mode       atomic.Bool
	v3WSURL      string
	v3WSEnabled  bool
	v3PushInt    int
	v3PullInt    int
	v3MetaMu     sync.RWMutex

	apiSuccess atomic.Uint64
	apiFailure atomic.Uint64
}

type ReportMetadata struct {
	ReportID        string
	Sequence        uint64
	AgentInstanceID string
	AgentVersion    string
	KernelType      string
	Capabilities    []string
	ConfigVersion   uint64
	ConfigError     string
}

// NewClient creates a new panel API client.
func NewClient(cfg config.PanelConfig) *Client {
	return &Client{
		baseURL:   strings.TrimRight(cfg.URL, "/"),
		token:     cfg.Token,
		nodeID:    cfg.NodeID,
		nodeType:  cfg.NodeType,
		machineID: cfg.MachineID,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        10,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// ForNode returns a new client bound to a specific node_id, sharing the
// same base URL, auth and HTTP transport. ETags and metric counters start fresh.
func (c *Client) ForNode(nodeID int) *Client {
	nc := &Client{
		baseURL:    c.baseURL,
		token:      c.token,
		nodeID:     nodeID,
		nodeType:   c.nodeType,
		machineID:  c.machineID,
		httpClient: c.httpClient,
	}
	nc.v3Mode.Store(c.v3Mode.Load())
	c.v3MetaMu.RLock()
	nc.v3WSURL = c.v3WSURL
	nc.v3WSEnabled = c.v3WSEnabled
	nc.v3PushInt = c.v3PushInt
	nc.v3PullInt = c.v3PullInt
	c.v3MetaMu.RUnlock()
	return nc
}

// ResetConfigETag clears the cached config ETag so the next GetConfig call
// returns a full response instead of 304. Used by machine mode after a
// pre-fetch to probe the transport type.
func (c *Client) ResetConfigETag() {
	c.configETag = ""
}

// Handshake calls the new v2 API to get WS config + initial data in one shot.
// In v3 mode, returns the WS metadata already negotiated during Bootstrap.
func (c *Client) Handshake() (*HandshakeResponse, error) {
	if c.v3Mode.Load() {
		c.v3MetaMu.RLock()
		hs := &HandshakeResponse{
			WebSocket: WSConfig{
				Enabled: c.v3WSEnabled,
				WSURL:   c.v3WSURL,
			},
			Settings: Settings{
				PushInterval: c.v3PushInt,
				PullInterval: c.v3PullInt,
			},
		}
		c.v3MetaMu.RUnlock()
		return hs, nil
	}
	resp, err := c.doRequest("POST", "/api/v2/server/handshake", nil, "")
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("handshake status %d: %s", resp.StatusCode, body)
	}

	var hs HandshakeResponse
	if err := json.NewDecoder(resp.Body).Decode(&hs); err != nil {
		return nil, fmt.Errorf("decode handshake: %w", err)
	}
	return &hs, nil
}

// Report sends consolidated traffic + alive + status data to the panel.
// The optional metrics map allows the node to submit richer telemetry
// (active connections, per-core CPU, GC stats, limiter hits, etc.)
// without changing the core schema of status.
func (c *Client) Report(meta ReportMetadata, traffic map[int][2]int64, profileTraffic map[string][2]int64, alive map[int][]string, online map[int]int,
	cpu float64, mem, swap, disk [2]uint64,
	metrics map[string]interface{},
) error {
	if c.v3Mode.Load() {
		type v3Traffic struct {
			UserID         uint  `json:"user_id"`
			RouteProfileID uint  `json:"route_profile_id,omitempty"`
			U              int64 `json:"u"`
			D              int64 `json:"d"`
		}
		var entries []v3Traffic
		for uid, td := range traffic {
			entries = append(entries, v3Traffic{UserID: uint(uid), U: td[0], D: td[1]})
		}
		for key, td := range profileTraffic {
			parts := strings.Split(key, ":")
			if len(parts) == 2 {
				uid, _ := strconv.Atoi(parts[0])
				pid, _ := strconv.Atoi(parts[1])
				if uid > 0 {
					entries = append(entries, v3Traffic{UserID: uint(uid), RouteProfileID: uint(pid), U: td[0], D: td[1]})
				}
			}
		}
		aliveMap := make(map[uint][]string, len(alive))
		onlineUsers := 0
		for uid, ips := range alive {
			aliveMap[uint(uid)] = ips
			if len(ips) > 0 {
				onlineUsers++
			}
		}
		v3c := NewV3Client(c.baseURL, c.token, buildinfo.InstanceID)
		return v3c.doJSON(context.Background(), http.MethodPost, "/api/v3/agent/report", map[string]any{
			"node_id":        c.nodeID,
			"config_version": meta.ConfigVersion,
			"config_error":   meta.ConfigError,
			"online_users":   onlineUsers,
			"traffic":        entries,
			"alive":          aliveMap,
		}, nil)
	}
	payload := map[string]interface{}{
		"report_id":         meta.ReportID,
		"sequence":          meta.Sequence,
		"agent_instance_id": meta.AgentInstanceID,
		"agent_version":     meta.AgentVersion,
		"kernel_type":       meta.KernelType,
		"capabilities":      meta.Capabilities,
		"config_version":    meta.ConfigVersion,
	}
	if meta.ConfigError != "" {
		payload["config_error"] = meta.ConfigError
	}

	if len(traffic) > 0 {
		t := trafficMapPool.Get().(map[string][2]int64)
		for uid, d := range traffic {
			t[strconv.Itoa(uid)] = d
		}
		payload["traffic"] = t
		defer func() {
			for k := range t {
				delete(t, k)
			}
			trafficMapPool.Put(t)
		}()
	}
	if len(profileTraffic) > 0 {
		payload["profile_traffic"] = profileTraffic
	}

	{
		a := aliveMapPool.Get().(map[string][]string)
		for uid, ips := range alive {
			a[strconv.Itoa(uid)] = ips
		}
		payload["alive"] = a
		defer func() {
			for k := range a {
				delete(a, k)
			}
			aliveMapPool.Put(a)
		}()
	}

	{
		o := onlineMapPool.Get().(map[string]int)
		for uid, count := range online {
			o[strconv.Itoa(uid)] = count
		}
		payload["online"] = o
		defer func() {
			for k := range o {
				delete(o, k)
			}
			onlineMapPool.Put(o)
		}()
	}

	status := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	payload["status"] = status

	if len(metrics) > 0 {
		payload["metrics"] = metrics
	}

	return c.postJSON("/api/v2/server/report", payload)
}

// decodeWeakRaw decodes an interface (from JSON map) into a struct using weak type conversion.
func decodeWeakRaw(input map[string]interface{}, output interface{}) error {
	config := &mapstructure.DecoderConfig{
		Metadata:         nil,
		Result:           output,
		WeaklyTypedInput: true,
		TagName:          "json",
		DecodeHook: mapstructure.ComposeDecodeHookFunc(
			func(f, t reflect.Type, v interface{}) (interface{}, error) {
				// Handle []interface{} -> StringOrArray
				if t == reflect.TypeOf(StringOrArray("")) && f.Kind() == reflect.Slice {
					arr, _ := v.([]interface{})
					var strs []string
					for _, x := range arr {
						if s, ok := x.(string); ok {
							strs = append(strs, s)
						}
					}
					return StringOrArray(strings.Join(strs, "\n")), nil
				}
				return v, nil
			},
			mapstructure.StringToSliceHookFunc(","),
		),
	}
	decoder, _ := mapstructure.NewDecoder(config)
	return decoder.Decode(input)
}

// configPath returns the API path for config fetching.
func (c *Client) configPath() string {
	if c.v3Mode.Load() {
		return fmt.Sprintf("/api/v3/agent/nodes/%d/config", c.nodeID)
	}
	if c.machineID > 0 {
		return "/api/v2/server/config"
	}
	return "/api/v1/server/UniProxy/config"
}

// userPath returns the API path for user fetching.
func (c *Client) userPath() string {
	if c.v3Mode.Load() {
		return fmt.Sprintf("/api/v3/agent/nodes/%d/users", c.nodeID)
	}
	if c.machineID > 0 {
		return "/api/v2/server/user"
	}
	return "/api/v1/server/UniProxy/user"
}

// GetConfig fetches node configuration. Returns nil if not modified (304).
func (c *Client) GetConfig() (*NodeConfig, error) {
	resp, err := c.doRequest("GET", c.configPath(), nil, c.configETag)
	if err != nil {
		return nil, fmt.Errorf("get config: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, body)
	}

	var raw map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode raw config: %w", err)
	}

	var cfg NodeConfig
	// Use mapstructure for weak type conversion (string -> int, bool -> string, etc.)
	if err := decodeWeakRaw(raw, &cfg); err != nil {
		return nil, fmt.Errorf("weak decode config: %w", err)
	}

	// Basic validation
	if cfg.Protocol == "" {
		return nil, fmt.Errorf("invalid config: missing protocol")
	}

	if etag := resp.Header.Get("ETag"); etag != "" {
		c.configETag = etag
	}
	return &cfg, nil
}

// GetUsers fetches available users. Returns nil if not modified (304).
func (c *Client) GetUsers() ([]User, error) {
	resp, err := c.doRequest("GET", c.userPath(), nil, c.userETag)
	if err != nil {
		return nil, fmt.Errorf("get users: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, body)
	}

	var usersResp UsersResponse
	if err := json.NewDecoder(resp.Body).Decode(&usersResp); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}

	if etag := resp.Header.Get("ETag"); etag != "" {
		c.userETag = etag
	}
	return usersResp.Users, nil
}

// PushTraffic submits per-user traffic data
func (c *Client) PushTraffic(data map[int][2]int64) error {
	if len(data) == 0 {
		return nil
	}
	payload := make(map[string]interface{}, len(data))
	for uid, traffic := range data {
		payload[strconv.Itoa(uid)] = traffic
	}
	return c.postJSON("/api/v1/server/UniProxy/push", payload)
}

// PushAlive submits online user IPs
func (c *Client) PushAlive(data map[int][]string) error {
	if len(data) == 0 {
		return nil
	}
	payload := make(map[string]interface{}, len(data))
	for uid, ips := range data {
		payload[strconv.Itoa(uid)] = ips
	}
	return c.postJSON("/api/v1/server/UniProxy/alive", payload)
}

// PushStatus submits system status to the panel
func (c *Client) PushStatus(cpu float64, mem, swap, disk [2]uint64) error {
	payload := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	return c.postJSON("/api/v1/server/UniProxy/status", payload)
}

// ResetETags clears cached ETags, forcing full responses
func (c *Client) ResetETags() {
	c.configETag = ""
	c.userETag = ""
}

// GetMachineNodes fetches the list of active nodes bound to this machine.
// Automatically probes the new Go Xboard v3 bootstrap endpoint first, falling back to v2 if unavailable.
func (c *Client) GetMachineNodes() (*MachineNodesResponse, error) {
	v3c := NewV3Client(c.baseURL, c.token, buildinfo.InstanceID)
	hostname, _ := os.Hostname()
	mihomoBin, _ := exec.LookPath("mihomo")
	var mihomoSHA, mihomoVer string
	if mihomoBin != "" {
		mihomoSHA, _ = FileSHA256(mihomoBin)
		mihomoVer = detectMihomoVersion(mihomoBin)
	}
	bs, err := v3c.Bootstrap(context.Background(), V3BootstrapRequest{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Hostname:      hostname,
		AgentVersion:  buildinfo.Version,
		MihomoVersion: mihomoVer,
		MihomoSHA256:  mihomoSHA,
		Capabilities:  buildinfo.Capabilities,
	})
	if err == nil && bs != nil {
		c.v3Mode.Store(true)
		c.v3MetaMu.Lock()
		c.v3WSURL = bs.WSURL
		c.v3WSEnabled = bs.WSEnabled
		c.v3PushInt = bs.PushInterval
		c.v3PullInt = bs.PullInterval
		c.v3MetaMu.Unlock()

		out := &MachineNodesResponse{
			BaseConfig: MachineBaseConfig{
				PushInterval: bs.PushInterval,
				PullInterval: bs.PullInterval,
			},
			KernelBinary: bs.KernelBinary,
		}
		for _, n := range bs.Nodes {
			out.Nodes = append(out.Nodes, MachineNode{
				ID:   int(n.ID),
				Type: n.Protocol,
				Name: n.Name,
			})
		}
		if bs.Update != nil {
			out.Update = &MachineUpdate{
				RequestID: bs.Update.RequestID,
				Version:   bs.Update.Version,
			}
		}
		return out, nil
	}

	resp, err := c.doRequest("POST", "/api/v2/server/machine/nodes", nil, "")
	if err != nil {
		return nil, fmt.Errorf("get machine nodes: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("machine nodes status %d: %s", resp.StatusCode, body)
	}

	var out MachineNodesResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode machine nodes: %w", err)
	}
	return &out, nil
}

// ReportMachineStatus sends machine-level load metrics to the panel.
// netIn/netOut are bytes/sec; negative values mean "unavailable" (first sample).
func (c *Client) ReportMachineStatus(kernelType string, cpu float64, mem, swap, disk [2]uint64, netIn, netOut float64) error {
	if c.v3Mode.Load() {
		mihomoBin, _ := exec.LookPath("mihomo")
		var mihomoSHA, mihomoVer string
		if mihomoBin != "" {
			mihomoSHA, _ = FileSHA256(mihomoBin)
			mihomoVer = detectMihomoVersion(mihomoBin)
		}
		v3c := NewV3Client(c.baseURL, c.token, buildinfo.InstanceID)
		return v3c.doJSON(context.Background(), http.MethodPost, "/api/v3/agent/status", map[string]any{
			"os":             runtime.GOOS,
			"arch":           runtime.GOARCH,
			"cpu":            cpu,
			"mem_total":      mem[0],
			"mem_used":       mem[1],
			"disk_total":     disk[0],
			"disk_used":      disk[1],
			"net_rx_rate":    int64(netIn),
			"net_tx_rate":    int64(netOut),
			"agent_version":  buildinfo.Version,
			"mihomo_version": mihomoVer,
			"mihomo_sha256":  mihomoSHA,
		}, nil)
	}
	payload := map[string]interface{}{
		"cpu":               cpu,
		"mem":               map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap":              map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk":              map[string]interface{}{"total": disk[0], "used": disk[1]},
		"agent_version":     buildinfo.Version,
		"kernel_type":       kernelType,
		"capabilities":      buildinfo.Capabilities,
		"agent_instance_id": buildinfo.InstanceID,
	}
	if netIn >= 0 && netOut >= 0 {
		payload["net"] = map[string]interface{}{"in_speed": netIn, "out_speed": netOut}
	}
	return c.postJSON("/api/v2/server/machine/status", payload)
}

// ClaimMachineUpdate atomically claims a pending fixed self-update request.
func (c *Client) ClaimMachineUpdate(requestID string) (bool, error) {
	path := "/api/v2/server/machine/update/claim"
	if c.v3Mode.Load() {
		path = "/api/v3/agent/update/claim"
	}
	var response struct {
		Accepted bool `json:"accepted"`
	}
	if err := c.postJSONDecode(path, map[string]interface{}{
		"request_id": requestID,
	}, &response); err != nil {
		return false, err
	}
	return response.Accepted, nil
}

// FinishMachineUpdate records a launch failure (success is detected after the
// service restarts with a new process instance ID).
func (c *Client) FinishMachineUpdate(requestID, status, message string) error {
	path := "/api/v2/server/machine/update/finish"
	if c.v3Mode.Load() {
		path = "/api/v3/agent/update/finish"
	}
	return c.postJSON(path, map[string]interface{}{
		"request_id": requestID,
		"status":     status,
		"message":    message,
	})
}

// injectAuth writes authentication fields into a payload map.
func (c *Client) injectAuth(m map[string]interface{}) {
	m["token"] = c.token
	m["agent_instance_id"] = buildinfo.InstanceID
	if c.machineID > 0 {
		m["machine_id"] = c.machineID
		if c.nodeID > 0 {
			m["node_id"] = c.nodeID
		}
	} else {
		m["node_id"] = c.nodeID
		if c.nodeType != "" {
			m["node_type"] = c.nodeType
		}
	}
}

// authQuery builds URL query parameters for GET requests.
func (c *Client) authQuery() url.Values {
	q := url.Values{}
	q.Set("token", c.token)
	if c.machineID > 0 {
		q.Set("machine_id", strconv.Itoa(c.machineID))
		if c.nodeID > 0 {
			q.Set("node_id", strconv.Itoa(c.nodeID))
		}
	} else {
		q.Set("node_id", strconv.Itoa(c.nodeID))
		if c.nodeType != "" {
			q.Set("node_type", c.nodeType)
		}
	}
	return q
}

// postJSON marshals a map payload (with auth fields injected) and POSTs it.
func (c *Client) postJSON(path string, payload map[string]interface{}) error {
	c.injectAuth(payload)

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	resp, err := c.doRequest("POST", path, body, "")
	if err != nil {
		return fmt.Errorf("post %s: %w", path, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("status %d: %s", resp.StatusCode, respBody)
	}
	c.apiSuccess.Add(1)
	return nil
}

func (c *Client) postJSONDecode(path string, payload map[string]interface{}, target interface{}) error {
	c.injectAuth(payload)
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	resp, err := c.doRequest("POST", path, body, "")
	if err != nil {
		return fmt.Errorf("post %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("status %d: %s", resp.StatusCode, respBody)
	}
	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

func (c *Client) doRequest(method, path string, body []byte, ifNoneMatch string) (*http.Response, error) {
	fullURL := c.baseURL + path

	var bodyReader io.Reader
	if method == "GET" {
		fullURL += "?" + c.authQuery().Encode()
	} else if body != nil {
		bodyReader = bytes.NewReader(body)
	} else {
		authOnly := make(map[string]interface{})
		c.injectAuth(authOnly)
		merged, _ := json.Marshal(authOnly)
		bodyReader = bytes.NewReader(merged)
	}

	req, err := http.NewRequest(method, fullURL, bodyReader)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.v3Mode.Load() {
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("X-Agent-Instance-ID", buildinfo.InstanceID)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	nlog.Core().Debug("panel request", "method", method, "path", path)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.apiFailure.Add(1)
		return nil, err
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		c.apiSuccess.Add(1)
	} else {
		c.apiFailure.Add(1)
	}

	nlog.Core().Debug("panel response", "method", method, "path", path, "status", resp.StatusCode)
	return resp, nil
}

// drainAndClose reads any remaining bytes (up to 512B) and closes the body.
// This allows the HTTP transport to reuse the underlying TCP connection.
func drainAndClose(body io.ReadCloser) {
	io.CopyN(io.Discard, body, 512)
	body.Close()
}

// APIMetrics holds aggregated API call statistics.
type APIMetrics struct {
	Success uint64
	Failure uint64
}

// SyncKernelBinary downloads and atomically replaces the local mihomo binary if SHA256 differs.
// Returns (updated=true, nil) when a new binary was installed and node subprocesses should restart.
func (c *Client) SyncKernelBinary(ctx context.Context, dir *V3KernelDirective) (bool, error) {
	if dir == nil {
		return false, nil
	}
	target, err := exec.LookPath("mihomo")
	if err != nil || target == "" {
		target = "/usr/local/bin/mihomo"
	}
	if curSHA, err := FileSHA256(target); err == nil && dir.SHA256 != "" && strings.EqualFold(curSHA, dir.SHA256) {
		return false, nil
	}
	v3c := NewV3Client(c.baseURL, c.token, buildinfo.InstanceID)
	if err := v3c.SyncMihomoBinary(ctx, dir, target); err != nil {
		return false, err
	}
	return true, nil
}

func detectMihomoVersion(binPath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, "-v").CombinedOutput()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if len(line) > 64 {
		line = line[:64]
	}
	return line
}

// SnapshotMetrics returns a snapshot of API metrics.
func (c *Client) SnapshotMetrics() APIMetrics {
	return APIMetrics{
		Success: c.apiSuccess.Load(),
		Failure: c.apiFailure.Load(),
	}
}
