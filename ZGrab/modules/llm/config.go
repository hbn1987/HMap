package llm

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Config is the offline inventory used by the LLM deployment scanner.
type Config struct {
	Version     string      `json:"version"`
	GeneratedAt string      `json:"generated_at"`
	Sources     []string    `json:"sources"`
	Notes       []string    `json:"notes"`
	Frameworks  []Framework `json:"frameworks"`
}

type Framework struct {
	Name          string     `json:"name"`
	Category      string     `json:"category"`
	OfficialPorts []int      `json:"official_ports"`
	Ports         []Port     `json:"ports"`
	Endpoints     []Endpoint `json:"endpoints"`
}

type Port struct {
	Port      int      `json:"port"`
	Transport string   `json:"transport"`
	Sources   []string `json:"sources"`
	Official  bool     `json:"official"`
	FOFACount int      `json:"fofa_count"`
	Protocols []string `json:"protocols"`
}

type Endpoint struct {
	Method       string   `json:"method"`
	Path         string   `json:"path"`
	Sources      []string `json:"sources"`
	Component    string   `json:"component"`
	Availability string   `json:"availability"`
	Purpose      string   `json:"purpose"`
	RequestHint  string   `json:"request_hint"`
	ResponseHint string   `json:"response_hint"`
}

type PortCandidate struct {
	Framework string   `json:"framework"`
	Category  string   `json:"category,omitempty"`
	Port      int      `json:"port"`
	Transport string   `json:"transport"`
	Sources   []string `json:"sources"`
	Official  bool     `json:"official"`
	FOFACount int      `json:"fofa_count,omitempty"`
	Protocols []string `json:"protocols,omitempty"`
}

type EndpointSource struct {
	Framework    string   `json:"framework"`
	Category     string   `json:"category,omitempty"`
	Method       string   `json:"method"`
	Path         string   `json:"path"`
	Sources      []string `json:"sources"`
	Component    string   `json:"component,omitempty"`
	Availability string   `json:"availability,omitempty"`
	Purpose      string   `json:"purpose,omitempty"`
	RequestHint  string   `json:"request_hint,omitempty"`
	ResponseHint string   `json:"response_hint,omitempty"`
}

func loadConfig(path string) (*Config, error) {
	if path == "" {
		return builtinDefault(), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.Frameworks) == 0 {
		return nil, fmt.Errorf("scanner config has no frameworks")
	}
	return &cfg, nil
}

func (c *Config) filterFrameworks(names []string) *Config {
	if len(names) == 0 {
		return c
	}
	allowed := make(map[string]struct{}, len(names))
	for _, name := range names {
		allowed[strings.ToLower(strings.TrimSpace(name))] = struct{}{}
	}
	out := *c
	out.Frameworks = nil
	for _, framework := range c.Frameworks {
		if _, ok := allowed[strings.ToLower(framework.Name)]; ok {
			out.Frameworks = append(out.Frameworks, framework)
		}
	}
	return &out
}

func (c *Config) portCandidates(preset string, explicitPorts []int) map[int][]PortCandidate {
	out := make(map[int][]PortCandidate)
	explicit := make(map[int]struct{}, len(explicitPorts))
	for _, port := range explicitPorts {
		explicit[port] = struct{}{}
	}
	for _, framework := range c.Frameworks {
		for _, port := range framework.Ports {
			if len(explicit) > 0 {
				if _, ok := explicit[port.Port]; !ok {
					continue
				}
			} else {
				switch preset {
				case "official":
					if !port.Official {
						continue
					}
				case "fofa":
					if !contains(port.Sources, "fofa") {
						continue
					}
				case "all", "":
				}
			}
			out[port.Port] = append(out[port.Port], PortCandidate{
				Framework: framework.Name,
				Category:  framework.Category,
				Port:      port.Port,
				Transport: normalizeTransport(port.Transport),
				Sources:   cloneStrings(port.Sources),
				Official:  port.Official,
				FOFACount: port.FOFACount,
				Protocols: cloneStrings(port.Protocols),
			})
		}
	}
	for _, port := range explicitPorts {
		if _, ok := out[port]; !ok {
			out[port] = []PortCandidate{customPortCandidate(port)}
		}
	}
	return out
}

func customPortCandidate(port int) PortCandidate {
	return PortCandidate{
		Framework: "custom",
		Port:      port,
		Transport: "tcp",
		Sources:   []string{"user"},
	}
}

func (c *Config) endpointSources() []EndpointSource {
	var out []EndpointSource
	for _, framework := range c.Frameworks {
		for _, endpoint := range framework.Endpoints {
			out = append(out, EndpointSource{
				Framework:    framework.Name,
				Category:     framework.Category,
				Method:       normalizeMethod(endpoint.Method),
				Path:         normalizePath(endpoint.Path),
				Sources:      cloneStrings(endpoint.Sources),
				Component:    endpoint.Component,
				Availability: endpoint.Availability,
				Purpose:      endpoint.Purpose,
				RequestHint:  endpoint.RequestHint,
				ResponseHint: endpoint.ResponseHint,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path == out[j].Path {
			if out[i].Method == out[j].Method {
				return out[i].Framework < out[j].Framework
			}
			return out[i].Method < out[j].Method
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func (c *Config) endpointsByFramework() map[string][]EndpointSource {
	out := make(map[string][]EndpointSource)
	for _, endpoint := range c.endpointSources() {
		out[endpoint.Framework] = append(out[endpoint.Framework], endpoint)
	}
	return out
}

func (c *Config) attributeExplicitEndpoints(endpoints []EndpointSource) []EndpointSource {
	if len(endpoints) == 0 {
		return nil
	}
	builtin := c.endpointSources()
	byFrameworkMethodPath := make(map[string]EndpointSource, len(builtin))
	for _, endpoint := range builtin {
		key := endpoint.Framework + "\x00" + endpoint.Method + "\x00" + endpoint.Path
		byFrameworkMethodPath[key] = endpoint
	}
	var out []EndpointSource
	for _, explicit := range endpoints {
		for _, framework := range c.Frameworks {
			key := framework.Name + "\x00" + explicit.Method + "\x00" + explicit.Path
			if candidate, ok := byFrameworkMethodPath[key]; ok {
				out = append(out, candidate)
				continue
			}
			out = append(out, EndpointSource{
				Framework: framework.Name,
				Category:  framework.Category,
				Method:    explicit.Method,
				Path:      explicit.Path,
				Sources:   []string{"user"},
			})
		}
	}
	return out
}

func parsePorts(value string) ([]int, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	seen := make(map[int]struct{})
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, err
			}
			end, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, err
			}
			if start > end {
				start, end = end, start
			}
			for port := start; port <= end; port++ {
				if err := validatePort(port); err != nil {
					return nil, err
				}
				seen[port] = struct{}{}
			}
			continue
		}
		port, err := strconv.Atoi(part)
		if err != nil {
			return nil, err
		}
		if err := validatePort(port); err != nil {
			return nil, err
		}
		seen[port] = struct{}{}
	}
	out := make([]int, 0, len(seen))
	for port := range seen {
		out = append(out, port)
	}
	sort.Ints(out)
	return out, nil
}

func parseEndpoints(value string) ([]EndpointSource, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var out []EndpointSource
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		method := "GET"
		path := part
		if strings.Contains(part, ":/") {
			pieces := strings.SplitN(part, ":", 2)
			method = strings.ToUpper(strings.TrimSpace(pieces[0]))
			path = strings.TrimSpace(pieces[1])
		}
		if method == "" {
			method = "GET"
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		out = append(out, EndpointSource{
			Framework: "custom",
			Method:    method,
			Path:      path,
			Sources:   []string{"user"},
		})
	}
	return out, nil
}

func parseCSV(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func normalizeSchemes(value string) ([]string, error) {
	values := parseCSV(value)
	if len(values) == 0 {
		return []string{"auto"}, nil
	}
	var out []string
	for _, scheme := range values {
		scheme = strings.ToLower(scheme)
		switch scheme {
		case "", "auto":
			return []string{"auto"}, nil
		case "http", "https":
			out = append(out, scheme)
		default:
			return nil, fmt.Errorf("unsupported scheme %q", scheme)
		}
	}
	return out, nil
}

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %d", port)
	}
	return nil
}

func contains(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

func cloneStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func normalizeMethod(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" || method == "—" || method == "-" {
		return "GET"
	}
	return method
}

func normalizePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		return "/" + path
	}
	return path
}

func normalizeTransport(transport string) string {
	transport = strings.ToLower(strings.TrimSpace(transport))
	if transport == "" {
		return "tcp"
	}
	return transport
}
