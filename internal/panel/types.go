package panel

import (
	"encoding/json"
	"fmt"
	"strings"
)

// StringOrArray is a type that can unmarshal from either a JSON string or an array of strings.
// When it's an array, the elements are joined with newlines.
type StringOrArray string

func (s *StringOrArray) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*s = StringOrArray(str)
		return nil
	}
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		*s = StringOrArray(strings.Join(arr, "\n"))
		return nil
	}
	return fmt.Errorf("StringOrArray: expected string or []string, got %s", string(data))
}

// PortSpec is a listener port specification that can unmarshal from either a
// JSON number (e.g. 443) or a JSON string (e.g. "401-429" or "401-429,8443").
type PortSpec string

func (p *PortSpec) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*p = ""
		return nil
	}
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*p = PortSpec(strings.TrimSpace(str))
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(data, &num); err == nil {
		if _, err := num.Int64(); err == nil {
			*p = PortSpec(num.String())
			return nil
		}
	}
	return fmt.Errorf("PortSpec: expected port number or string, got %s", string(data))
}

// HandshakeResponse is the response from POST /api/v2/server/handshake
type HandshakeResponse struct {
	WebSocket WSConfig `json:"websocket"`
	Settings  Settings `json:"settings"`
}

func (h *HandshakeResponse) UnmarshalJSON(data []byte) error {
	type Alias HandshakeResponse
	aux := &struct {
		Settings json.RawMessage `json:"settings"`
		*Alias
	}{
		Alias: (*Alias)(h),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	// If settings is an empty array [], skip unmarshaling it into the struct
	if len(aux.Settings) > 0 && string(aux.Settings) != "[]" {
		if err := json.Unmarshal(aux.Settings, &h.Settings); err != nil {
			return err
		}
	}
	return nil
}

// WSConfig holds WebSocket connection settings from the panel
type WSConfig struct {
	Enabled bool   `json:"enabled"`
	WSURL   string `json:"ws_url,omitempty"`
}

// Settings holds panel-defined intervals
type Settings struct {
	PushInterval int `json:"push_interval"`
	PullInterval int `json:"pull_interval"`
}

// MachineNode is a single entry returned by GET /api/v2/server/machine/nodes.
type MachineNode struct {
	ID   int    `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// MachineNodesResponse is the response from GET /api/v2/server/machine/nodes or v3 bootstrap.
type MachineNodesResponse struct {
	Nodes        []MachineNode      `json:"nodes"`
	BaseConfig   MachineBaseConfig  `json:"base_config"`
	Update       *MachineUpdate     `json:"update,omitempty"`
	KernelBinary *V3KernelDirective `json:"kernel_binary,omitempty"`
}

// MachineUpdate is a fixed self-update request. It never carries a command.
type MachineUpdate struct {
	RequestID string `json:"request_id"`
	Version   string `json:"version"`
}

// MachineBaseConfig holds polling intervals for machine mode.
type MachineBaseConfig struct {
	PushInterval int `json:"push_interval"`
	PullInterval int `json:"pull_interval"`
}

// NodeConfig is the response from GET /api/v1/server/UniProxy/config
type NodeConfig struct {
	// NodeID is populated in machine-mode WS events for routing.
	NodeID          int                    `json:"node_id,omitempty"`
	Protocol        string                 `json:"protocol"`
	ListenIP        string                 `json:"listen_ip"`
	ServerPort      PortSpec               `json:"server_port"`
	Network         string                 `json:"network"`
	NetworkSettings map[string]interface{} `json:"networkSettings"`
	BaseConfig      BaseConfig             `json:"base_config"`
	Routes          []RouteRule            `json:"routes"`

	// Kernel settings (Xboard extension)
	KernelType       string            `json:"kernel_type,omitempty"`      // "mihomo"
	KernelLogLevel   string            `json:"kernel_log_level,omitempty"` // "info", "warn", etc.
	CustomOutbounds  []OutboundConfig  `json:"custom_outbounds,omitempty"`
	CustomRoutes     []map[string]any  `json:"custom_routes,omitempty"`
	CustomRouteRules []CustomRouteRule `json:"custom_route_rules,omitempty"`
	// Normalized panel-managed routing objects. These coexist with the raw
	// escape hatches above so older installations remain compatible.
	ConfigVersion     uint64            `json:"config_version,omitempty"`
	OutboundTemplates []OutboundConfig  `json:"outbound_templates,omitempty"`
	RouteRulesV2      []CustomRouteRule `json:"route_rules_v2,omitempty"`
	RouteProfiles     []RouteProfile    `json:"route_profiles,omitempty"`
	RuleSets          []RuleSet         `json:"rule_sets,omitempty"`

	// Kernel names the active proxy kernel. Always "mihomo" in this build.
	Kernel string `json:"kernel,omitempty"`
	// Mihomo is the ready-to-use mihomo document fragment generated by the
	// panel: listeners, rule-providers, rules, sub-rules and sniffer.
	Mihomo *MihomoConfig `json:"mihomo,omitempty"`

	// Certificate settings (Xboard extension)
	CertConfig *CertConfig `json:"cert_config,omitempty"`
	AutoTLS    bool        `json:"auto_tls,omitempty"` // Deprecated: use CertConfig
	Domain     string      `json:"domain,omitempty"`   // Deprecated: use CertConfig

	// Shadowsocks
	Cipher    string `json:"cipher,omitempty"`
	Plugin    string `json:"plugin,omitempty"`
	PluginOpt string `json:"plugin_opts,omitempty"`
	ServerKey string `json:"server_key,omitempty"`

	// VMess / VLESS
	TLS         int                    `json:"tls,omitempty"`
	Flow        string                 `json:"flow,omitempty"`
	Decryption  string                 `json:"decryption,omitempty"`
	TLSSettings map[string]interface{} `json:"tls_settings,omitempty"`

	// Trojan
	Host       string `json:"host,omitempty"`
	ServerName string `json:"server_name,omitempty"`

	// Hysteria
	Version      int    `json:"version,omitempty"`
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfs-password,omitempty"`

	// TUIC
	CongestionControl string `json:"congestion_control,omitempty"`

	// AnyTLS
	PaddingScheme StringOrArray `json:"padding_scheme,omitempty"`

	// Mieru
	Transport      string `json:"transport,omitempty"`
	TrafficPattern string `json:"traffic_pattern,omitempty"`

	// Multiplex
	Multiplex *MultiplexConfig `json:"multiplex,omitempty"`

	// Proxy Protocol (supports both top-level and networkSettings for compatibility)
	AcceptProxyProtocol bool `json:"accept_proxy_protocol,omitempty"`
}

// GetProxyProtocol returns true if AcceptProxyProtocol is set either at node level
// or in networkSettings (for panel compatibility).
func (nc *NodeConfig) GetProxyProtocol() bool {
	if nc.AcceptProxyProtocol {
		return true
	}
	if nc.NetworkSettings != nil {
		if v, ok := nc.NetworkSettings["acceptProxyProtocol"]; ok {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return false
}

type MultiplexConfig struct {
	Enabled        bool          `json:"enabled"`
	Protocol       string        `json:"protocol"`
	MaxConnections int           `json:"max_connections"`
	MinStreams     int           `json:"min_streams"`
	MaxStreams     int           `json:"max_streams"`
	Padding        bool          `json:"padding"`
	Brutal         *BrutalConfig `json:"brutal,omitempty"`
}

type BrutalConfig struct {
	Enabled  bool `json:"enabled"`
	UpMbps   int  `json:"up_mbps"`
	DownMbps int  `json:"down_mbps"`
}

// CertConfig holds certificate automation settings from the panel.
// The panel may send the mode field as either "cert_mode" or "mode";
// a custom UnmarshalJSON handles both.
type CertConfig struct {
	CertMode    string            `json:"cert_mode"`    // none, dns, http, self, file, content
	Domain      string            `json:"domain"`       // Certificate domain
	Email       string            `json:"email"`        // ACME email
	DNSProvider string            `json:"dns_provider"` // dns mode: cloudflare, alidns, etc.
	DNSEnv      map[string]string `json:"dns_env"`      // Provider-specific API keys/tokens
	HTTPPort    int               `json:"http_port"`    // ACME HTTP-01 local port (default 80)
	CertFile    string            `json:"cert_file"`    // file mode: path to cert file
	KeyFile     string            `json:"key_file"`     // file mode: path to key file
	CertContent string            `json:"cert_content"` // content mode: certificate raw string
	KeyContent  string            `json:"key_content"`  // content mode: private key raw string
}

func (c *CertConfig) UnmarshalJSON(data []byte) error {
	type plain CertConfig
	var raw struct {
		plain
		ModeFallback string `json:"mode"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*c = CertConfig(raw.plain)
	if c.CertMode == "" && raw.ModeFallback != "" {
		c.CertMode = raw.ModeFallback
	}
	return nil
}

// OutboundConfig defines a custom outbound for kernel
type OutboundConfig struct {
	ID       string         `json:"id,omitempty"`
	Tag      string         `json:"tag"`                 // Unique tag for routing
	Protocol string         `json:"protocol"`            // vmess, vless, shadowsocks, wireguard, etc.
	Settings map[string]any `json:"settings,omitempty"`  // Protocol-specific settings
	ProxyTag string         `json:"proxy_tag,omitempty"` // Chain proxy: next outbound tag
}

// RouteProfile describes a selectable authenticated identity and its outbound.
// The actual per-user UUID is delivered with User.Identities.
type RouteProfile struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	OutboundTag string `json:"outbound_tag"`
}

// RuleSet is a logical matcher with kernel-native sources. A node selects the
// source for its active core, allowing the same route template to be attached
// to several machines without sharing incompatible file formats.
type RuleSet struct {
	Tag    string         `json:"tag"`
	Mihomo *MihomoRuleSet `json:"mihomo,omitempty"`
	Legacy map[string]any `json:"legacy,omitempty"`
}

// MihomoRuleSet is a single mihomo `rule-providers` entry.
type MihomoRuleSet struct {
	Type      string              `json:"type,omitempty"`     // http | file | inline
	Behavior  string              `json:"behavior,omitempty"` // domain | ipcidr | classical
	Format    string              `json:"format,omitempty"`   // yaml | text | mrs
	URL       string              `json:"url,omitempty"`
	Path      string              `json:"path,omitempty"`
	Interval  int                 `json:"interval,omitempty"` // seconds
	Proxy     string              `json:"proxy,omitempty"`
	SizeLimit int                 `json:"size_limit,omitempty"`
	Header    map[string][]string `json:"header,omitempty"`
	Payload   []string            `json:"payload,omitempty"`
}

// MihomoConfig is the mihomo document fragment the panel generates for a node.
// Keys mirror mihomo's own YAML so the block can be merged verbatim.
type MihomoConfig struct {
	Listeners     []map[string]any    `json:"listeners,omitempty"`
	RuleProviders map[string]any      `json:"rule-providers,omitempty"`
	Rules         []string            `json:"rules,omitempty"`
	SubRules      map[string][]string `json:"sub-rules,omitempty"`
	Sniffer       map[string]any      `json:"sniffer,omitempty"`
	// UsersShape tells the agent which `users` container the listener expects:
	// map | array_user_password | array_uuid | array_password | "" (single
	// credential inbounds).
	UsersShape string `json:"users_shape,omitempty"`
}

type BaseConfig struct {
	PushInterval int `json:"push_interval"`
	PullInterval int `json:"pull_interval"`
}

type RouteRule struct {
	ID          int      `json:"id"`
	Match       []string `json:"match"`
	Action      string   `json:"action"`
	ActionValue string   `json:"action_value,omitempty"`
}

type CustomRouteRule struct {
	Name     string      `json:"name,omitempty"`
	Disabled bool        `json:"disabled,omitempty"`
	Match    RouteMatch  `json:"match,omitempty"`
	Action   RouteAction `json:"action"`
}

type RouteMatch struct {
	RuleSets       []string `json:"rule_sets,omitempty"`
	Domains        []string `json:"domains,omitempty"`
	DomainSuffixes []string `json:"domain_suffixes,omitempty"`
	IPCIDRs        []string `json:"ip_cidrs,omitempty"`
	Ports          []string `json:"ports,omitempty"`
	Networks       []string `json:"networks,omitempty"`
	SourceCIDRs    []string `json:"source_cidrs,omitempty"`
	SourcePorts    []string `json:"source_ports,omitempty"`
}

type RouteAction struct {
	Type   string `json:"type"`
	Target string `json:"target,omitempty"`
}

// User represents a user returned by the panel
type User struct {
	ID          int            `json:"id"`
	UUID        string         `json:"uuid"`
	SpeedLimit  int            `json:"speed_limit"`  // Mbps, 0 = unlimited
	DeviceLimit int            `json:"device_limit"` // max devices, 0 = unlimited
	Identities  []UserIdentity `json:"identities,omitempty"`
}

// UserIdentity is a deterministic alternate VLESS UUID or Trojan password. Its
// distinct auth_user lets both kernels route and account it back to the base user.
type UserIdentity struct {
	ProfileID   string `json:"profile_id"`
	ProfileName string `json:"profile_name"`
	UUID        string `json:"uuid"`
	AuthUser    string `json:"auth_user"`
	OutboundTag string `json:"outbound_tag"`
}

type UsersResponse struct {
	Users []User `json:"users"`
}
