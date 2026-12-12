// Package mihomo runs a mihomo (Clash.Meta) instance for a single node.
//
// Unlike sing-box and Xray, mihomo keeps its listener/route/tunnel state in
// process-global variables, so one mihomo instance is one OS process. The
// backend therefore writes a config.yaml into the node's runtime directory,
// spawns the mihomo binary, and drives it through the external-controller REST
// API for accounting and connection control.
package mihomo

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// Options control the runtime-facing parts of the generated document.
type Options struct {
	Kernel config.KernelConfig
	// ExternalController is the host:port the agent will talk to. Empty
	// disables the API (and therefore accounting).
	ExternalController string
	// Secret is the bearer token for the external controller.
	Secret string
	// LogLevel is the mihomo log level (silent, error, warning, info, debug).
	LogLevel string
	// CustomConfig is a locally supplied mihomo document (kernel.custom_config)
	// deep-merged over the generated one, so an operator can override or extend
	// anything the panel does not model.
	CustomConfig map[string]any
	// ExtraProxies are locally supplied proxy entries (kernel.custom_outbound)
	// appended to the generated proxies.
	ExtraProxies []map[string]any
}

// BuildConfig renders the complete mihomo configuration document for a node.
//
// The panel already produces the kernel-native parts (listeners,
// rule-providers, rules, sub-rules, sniffer). This function adds the runtime
// envelope (controller, logging, geo data), injects the per-user credential
// list in the shape the listener expects, and materialises custom outbounds as
// mihomo proxies so rule actions can target them.
func BuildConfig(spec *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert, opts Options) (map[string]any, error) {
	if spec == nil {
		return nil, fmt.Errorf("mihomo: node spec is required")
	}

	doc := baseConfig(spec, opts)

	credentials := userCredentials(users)

	listeners, err := buildListeners(spec, credentials, tls)
	if err != nil {
		return nil, err
	}
	if len(listeners) > 0 {
		doc["listeners"] = listeners
	}

	if proxies := buildProxies(spec); len(proxies) > 0 {
		doc["proxies"] = proxies
	}
	if len(opts.ExtraProxies) > 0 {
		existing, _ := doc["proxies"].([]map[string]any)
		doc["proxies"] = append(existing, opts.ExtraProxies...)
	}

	rules := buildRules(spec, credentials)
	if len(rules) > 0 {
		doc["rules"] = rules
	}
	if spec.Mihomo != nil {
		if len(spec.Mihomo.RuleProviders) > 0 {
			doc["rule-providers"] = spec.Mihomo.RuleProviders
		}
		if len(spec.Mihomo.SubRules) > 0 {
			doc["sub-rules"] = spec.Mihomo.SubRules
		}
		if len(spec.Mihomo.Sniffer) > 0 {
			doc["sniffer"] = spec.Mihomo.Sniffer
		}
	}

	// The local override is applied last so it can replace anything.
	if len(opts.CustomConfig) > 0 {
		doc = MergeCustomConfig(doc, opts.CustomConfig)
	}

	return doc, nil
}

// baseConfig emits the top-level options a proxy node needs. It deliberately
// keeps DNS/proxy-group defaults minimal: the panel's routing template and the
// listener rule set own the policy.
func baseConfig(spec *model.NodeSpec, opts Options) map[string]any {
	doc := map[string]any{
		"mode":      "rule",
		"log-level": normalizeLogLevel(firstNonEmpty(opts.LogLevel, spec.KernelLogLevel)),
		"ipv6":      true,
		"allow-lan": true,
		// A proxy node serves listeners; it must not also open the local
		// mixed-port proxy, so the port keys are explicitly disabled.
		"mixed-port":     0,
		"port":           0,
		"socks-port":     0,
		"tcp-concurrent": true,
		"unified-delay":  true,
		"profile": map[string]any{
			"store-selected": false,
			"store-fake-ip":  false,
		},
	}

	if opts.ExternalController != "" {
		doc["external-controller"] = opts.ExternalController
		if opts.Secret != "" {
			doc["secret"] = opts.Secret
		}
	}

	if dir := strings.TrimSpace(opts.Kernel.GeoDataDir); dir != "" {
		// Keep the geo databases shared between nodes instead of duplicating
		// them per runtime directory.
		doc["geodata-mode"] = false
	}

	return doc
}

// userCredential is one authenticatable credential of a user.
//
// The listener username is always the credential itself. That is not a style
// choice: mihomo authenticates the username/password inbounds (http, socks,
// mixed, trusttunnel, shadowquic) with HTTP Basic, whose userid ends at the
// first colon, and it keys the tuic and mieru user maps by uuid/username. The
// panel's subscription already sends the credential as the username for those
// inbounds, so anything else fails authentication.
type userCredential struct {
	Username  string
	UserID    int
	ProfileID string
}

// userCredentials expands every user and route-profile identity into the
// credentials the listener must accept.
func userCredentials(users []model.UserSpec) []userCredential {
	out := make([]userCredential, 0, len(users))
	for _, user := range users {
		if user.UUID == "" {
			continue
		}
		out = append(out, userCredential{
			Username: user.UUID,
			UserID:   user.ID,
		})
		for _, identity := range user.Identities {
			credential := identity.UUID
			if credential == "" {
				credential = user.UUID
			}
			out = append(out, userCredential{
				Username:  credential,
				UserID:    user.ID,
				ProfileID: identity.ProfileID,
			})
		}
	}
	return out
}

// buildListeners clones the panel listeners and injects the user list.
func buildListeners(spec *model.NodeSpec, credentials []userCredential, tls kernel.TLSCert) ([]map[string]any, error) {
	if spec.Mihomo == nil || len(spec.Mihomo.Listeners) == 0 {
		return nil, fmt.Errorf("mihomo: node %q has no mihomo listeners in its config; upgrade the panel or re-save the node", spec.Protocol)
	}

	shape := strings.TrimSpace(spec.UsersShape)

	listeners := make([]map[string]any, 0, len(spec.Mihomo.Listeners))
	for _, raw := range spec.Mihomo.Listeners {
		listener := deepCopyMap(raw)

		// A REALITY listener must not carry a certificate: mihomo rejects the
		// combination with "security modes are mutually exclusive: certificate,
		// reality", which leaves the port unbound.
		if tls.HasCert() && !hasTLSMaterial(listener) && !hasRealityConfig(listener) {
			listener["certificate"] = string(tls.CertPEM)
			listener["private-key"] = string(tls.KeyPEM)
		}

		userFlow := ""
		if shape == model.MihomoUsersArrayUUID {
			if rawFlow, ok := listener["flow"].(string); ok {
				userFlow = strings.TrimSpace(rawFlow)
				delete(listener, "flow")
			}
		}

		if shaped := shapeUsers(shape, credentials, userFlow); shaped != nil {
			listener["users"] = shaped
		}

		listeners = append(listeners, listener)
	}
	return listeners, nil
}

func hasTLSMaterial(listener map[string]any) bool {
	cert, _ := listener["certificate"].(string)
	key, _ := listener["private-key"].(string)
	return cert != "" && key != ""
}

// hasRealityConfig reports whether the listener authenticates with REALITY.
// Such a listener owns its own security mode and must never also receive a
// certificate.
func hasRealityConfig(listener map[string]any) bool {
	raw, ok := listener["reality-config"]
	if !ok || raw == nil {
		return false
	}
	if m, ok := raw.(map[string]any); ok {
		return len(m) > 0
	}
	return true
}

// shapeUsers renders the container mihomo expects for the inbound type.
// A nil result means the inbound authenticates with a single credential
// (shadowsocks, snell) and must not carry a users list.
func shapeUsers(shape string, credentials []userCredential, flow string) any {
	if shape == "" || len(credentials) == 0 {
		return nil
	}

	switch shape {
	case model.MihomoUsersMap:
		out := make(map[string]string, len(credentials))
		for _, entry := range credentials {
			out[entry.Username] = entry.Username
		}
		return out
	case model.MihomoUsersArrayUserPassword:
		out := make([]map[string]any, 0, len(credentials))
		for _, entry := range credentials {
			out = append(out, map[string]any{"username": entry.Username, "password": entry.Username})
		}
		return out
	case model.MihomoUsersArrayUUID:
		out := make([]map[string]any, 0, len(credentials))
		for _, entry := range credentials {
			item := map[string]any{"username": entry.Username, "uuid": entry.Username}
			if flow != "" {
				item["flow"] = flow
			}
			out = append(out, item)
		}
		return out
	case model.MihomoUsersArrayPassword:
		out := make([]map[string]any, 0, len(credentials))
		for _, entry := range credentials {
			out = append(out, map[string]any{"username": entry.Username, "password": entry.Username})
		}
		return out
	default:
		return nil
	}
}

// buildRules prepends the per-route-profile dispatch rules. mihomo selects an
// exit with IN-USER, which is how the panel's route profiles are expressed for
// this kernel.
func buildRules(spec *model.NodeSpec, credentials []userCredential) []string {
	var rules []string

	// mihomo expresses a route profile with an IN-USER rule, which needs a
	// per-user credential list. A single-credential inbound (shadowsocks,
	// snell) has no users_shape, so its profiles cannot be dispatched; report
	// that instead of failing the whole node.
	if len(spec.RouteProfiles) > 0 && strings.TrimSpace(spec.UsersShape) == "" {
		nlog.Core().Warn("route profiles are ignored: this inbound authenticates with a single credential",
			"protocol", spec.Protocol, "profiles", len(spec.RouteProfiles))
	}

	profilesByUser := routeProfileTargets(spec, credentials)
	if len(profilesByUser) > 0 {
		ordered := make([]string, 0, len(profilesByUser))
		for username := range profilesByUser {
			ordered = append(ordered, username)
		}
		sort.Strings(ordered)
		for _, username := range ordered {
			rules = append(rules, fmt.Sprintf("IN-USER,%s,%s", username, profilesByUser[username]))
		}
	}

	if spec.Mihomo != nil {
		rules = append(rules, spec.Mihomo.Rules...)
	}

	// The panel's rules already terminate with MATCH; add a default only when
	// nothing else would catch the traffic.
	if !hasMatchRule(rules) {
		rules = append(rules, "MATCH,DIRECT")
	}
	return rules
}

// routeProfileTargets maps each identity's listener username to its outbound
// tag, which is how a route profile selects its exit.
func routeProfileTargets(spec *model.NodeSpec, credentials []userCredential) map[string]string {
	if len(spec.RouteProfiles) == 0 || len(credentials) == 0 {
		return nil
	}
	byProfile := make(map[string]string, len(spec.RouteProfiles))
	for _, profile := range spec.RouteProfiles {
		if profile.ID == "" || strings.TrimSpace(profile.OutboundTag) == "" {
			continue
		}
		byProfile[profile.ID] = profile.OutboundTag
	}
	if len(byProfile) == 0 {
		return nil
	}

	out := map[string]string{}
	for _, credential := range credentials {
		if credential.ProfileID == "" {
			continue
		}
		if target, ok := byProfile[credential.ProfileID]; ok {
			out[credential.Username] = target
		}
	}
	return out
}

func hasMatchRule(rules []string) bool {
	for _, rule := range rules {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(rule)), "MATCH,") {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// normalizeLogLevel translates the agent's log level vocabulary into the set
// mihomo accepts: silent, error, warning, info, debug.
//
// This is not cosmetic. The agent's own default is `warn`, and mihomo rejects
// that outright with "invalid log-level" — it then refuses the entire config,
// so `mihomo -t` fails and the node never starts.
func normalizeLogLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "silent", "off", "none", "disabled":
		return "silent"
	case "error", "fatal", "panic", "critical":
		return "error"
	case "warn", "warning":
		return "warning"
	case "info", "notice":
		return "info"
	case "debug", "trace", "verbose":
		return "debug"
	default:
		return "warning"
	}
}
