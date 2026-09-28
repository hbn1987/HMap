// Package llm implements discovery probes for self-hosted LLM frameworks.
package llm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zmap/zgrab2"
)

type Flags struct {
	zgrab2.BaseFlags `group:"Basic Options"`
	zgrab2.TLSFlags  `group:"TLS Options"`

	ConfigFile           string        `long:"config" description:"Optional external JSON inventory; built-in offline rules are used when omitted"`
	PortPreset           string        `long:"preset" default:"all" description:"Port preset: all, official, or fofa"`
	Ports                string        `long:"ports" description:"Override ports with a comma-separated list or ranges"`
	Endpoints            string        `long:"endpoints" description:"Override endpoints, for example GET:/v1/models,POST:/v1/chat/completions"`
	Frameworks           string        `long:"frameworks" description:"Restrict built-in rules to comma-separated framework names"`
	Schemes              string        `long:"schemes" default:"auto" description:"HTTP schemes: auto, http, https, or comma-separated"`
	EndpointScope        string        `long:"endpoint-scope" default:"port" description:"Endpoint selection scope: port or all"`
	IncludeClosed        bool          `long:"include-closed" description:"Include closed TCP ports in the module result"`
	OnlyMatches          bool          `long:"only-matches" description:"Include only HTTP probes classified as matches"`
	SkipHTTP             bool          `long:"skip-http" description:"Only perform TCP port discovery"`
	MaxBodyBytes         int64         `long:"max-body" default:"8192" description:"Maximum response bytes retained for output and offline analysis"`
	POSTBody             string        `long:"post-body" default:"{}" description:"Body sent to POST, PUT, and PATCH probes"`
	UserAgent            string        `long:"user-agent" default:"llm-scan-zgrab2/0.1" description:"HTTP User-Agent"`
	ProbeTimeout         time.Duration `long:"probe-timeout" default:"3s" description:"Timeout for each TCP or HTTP probe"`
	PerTargetConcurrency int           `long:"per-target-concurrency" default:"4" description:"Concurrent port jobs for one target"`
}

func (flags Flags) Validate(_ []string) error {
	switch flags.PortPreset {
	case "", "all", "official", "fofa":
	default:
		return errors.New("--preset must be one of: all, official, fofa")
	}
	switch flags.EndpointScope {
	case "port", "all":
	default:
		return errors.New("--endpoint-scope must be one of: port, all")
	}
	if flags.MaxBodyBytes <= 0 {
		return errors.New("--max-body must be positive")
	}
	if flags.ProbeTimeout <= 0 {
		return errors.New("--probe-timeout must be positive")
	}
	if flags.PerTargetConcurrency <= 0 {
		return errors.New("--per-target-concurrency must be positive")
	}
	if _, err := parsePorts(flags.Ports); err != nil {
		return fmt.Errorf("invalid --ports: %w", err)
	}
	if _, err := parseEndpoints(flags.Endpoints); err != nil {
		return fmt.Errorf("invalid --endpoints: %w", err)
	}
	if _, err := normalizeSchemes(flags.Schemes); err != nil {
		return err
	}
	return nil
}

func NewModule() *zgrab2.TypedModule[Flags, Scanner, *Scanner] {
	return zgrab2.NewTypedModule[Flags, Scanner, *Scanner](
		"llm",
		"Self-hosted LLM framework discovery",
		"Probe the official ports and documented endpoints of 15 self-hosted LLM frameworks.",
		0,
	)
}

type Scanner struct {
	zgrab2.BaseScanner
	config          *Flags
	inventory       *Config
	ports           map[int][]PortCandidate
	endpoints       []EndpointSource
	byFramework     map[string][]EndpointSource
	customEndpoints bool
	schemes         []string
}

type Results struct {
	ConfigVersion string       `json:"config_version"`
	ConfigSources []string     `json:"config_sources,omitempty"`
	Ports         []PortResult `json:"ports,omitempty"`
	Summary       Summary      `json:"summary"`
}

type Summary struct {
	PortsAttempted  int `json:"ports_attempted"`
	PortsOpen       int `json:"ports_open"`
	HTTPProbes      int `json:"http_probes"`
	EndpointMatches int `json:"endpoint_matches"`
}

type PortResult struct {
	Timestamp           string            `json:"timestamp"`
	Port                int               `json:"port"`
	Transport           string            `json:"transport"`
	Open                bool              `json:"open"`
	LatencyMS           int64             `json:"latency_ms"`
	Error               string            `json:"error,omitempty"`
	FrameworkCandidates []PortCandidate   `json:"framework_candidates,omitempty"`
	Endpoints           []HTTPProbeResult `json:"endpoints,omitempty"`
	scanErr             error
	matchCount          int
	probeCount          int
}

type HTTPProbeResult struct {
	Timestamp           string           `json:"timestamp"`
	Transport           string           `json:"transport"`
	Scheme              string           `json:"scheme"`
	Method              string           `json:"method"`
	Path                string           `json:"path"`
	URL                 string           `json:"url"`
	LatencyMS           int64            `json:"latency_ms"`
	StatusCode          int              `json:"status_code,omitempty"`
	Matched             bool             `json:"matched"`
	MatchReason         string           `json:"match_reason,omitempty"`
	Error               string           `json:"error,omitempty"`
	ContentType         string           `json:"content_type,omitempty"`
	Server              string           `json:"server,omitempty"`
	Title               string           `json:"title,omitempty"`
	BodySHA256          string           `json:"body_sha256,omitempty"`
	BodyPreview         string           `json:"body_preview,omitempty"`
	JSONFields          []string         `json:"json_fields,omitempty"`
	EndpointSources     []EndpointSource `json:"endpoint_sources,omitempty"`
	FrameworkCandidates []PortCandidate  `json:"framework_candidates,omitempty"`
}

type endpointGroup struct {
	Method  string
	Path    string
	Sources []EndpointSource
}

func (scanner *Scanner) Init(flags zgrab2.ScanFlags) error {
	parsed, ok := flags.(*Flags)
	if !ok {
		return zgrab2.ErrMismatchedFlags
	}
	if err := parsed.Validate(nil); err != nil {
		return err
	}
	inventory, err := loadConfig(parsed.ConfigFile)
	if err != nil {
		return fmt.Errorf("load LLM inventory: %w", err)
	}
	inventory = inventory.filterFrameworks(parseCSV(parsed.Frameworks))
	if len(inventory.Frameworks) == 0 {
		return errors.New("no frameworks selected")
	}
	explicitPorts, err := parsePorts(parsed.Ports)
	if err != nil {
		return err
	}
	explicitEndpoints, err := parseEndpoints(parsed.Endpoints)
	if err != nil {
		return err
	}
	schemes, err := normalizeSchemes(parsed.Schemes)
	if err != nil {
		return err
	}

	scanner.config = parsed
	scanner.inventory = inventory
	scanner.ports = inventory.portCandidates(parsed.PortPreset, explicitPorts)
	scanner.endpoints = inventory.endpointSources()
	scanner.byFramework = inventory.endpointsByFramework()
	scanner.customEndpoints = len(explicitEndpoints) > 0
	if scanner.customEndpoints {
		scanner.endpoints = inventory.attributeExplicitEndpoints(explicitEndpoints)
	}
	scanner.schemes = schemes
	scanner.SetBaseFlags(&parsed.BaseFlags)
	scanner.DialerGroupConfig = &zgrab2.DialerGroupConfig{
		TransportAgnosticDialerProtocol: zgrab2.TransportTCP,
		NeedSeparateL4Dialer:            true,
		BaseFlags:                       &parsed.BaseFlags,
		TLSEnabled:                      true,
		TLSFlags:                        &parsed.TLSFlags,
	}
	return nil
}

func (scanner *Scanner) Scan(ctx context.Context, dialGroup *zgrab2.DialerGroup, target *zgrab2.ScanTarget) (zgrab2.ScanStatus, any, error) {
	if dialGroup == nil || dialGroup.L4Dialer == nil || dialGroup.TLSWrapper == nil {
		return zgrab2.SCAN_INVALID_INPUTS, nil, errors.New("LLM scanner requires an L4 dialer and TLS wrapper")
	}
	ports := scanner.portsForTarget(target)
	if len(ports) == 0 {
		return zgrab2.SCAN_INVALID_INPUTS, nil, errors.New("no ports selected")
	}

	client, closeClient := scanner.newHTTPClient(ctx, dialGroup, target)
	defer closeClient()

	portNumbers := sortedPortNumbers(ports)
	jobQueue := make(chan int)
	resultQueue := make(chan PortResult, len(portNumbers))
	workerCount := min(scanner.config.PerTargetConcurrency, len(portNumbers))
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for port := range jobQueue {
				resultQueue <- scanner.scanPort(ctx, dialGroup, client, target, port, ports[port])
			}
		}()
	}
	go func() {
		defer close(jobQueue)
		for _, port := range portNumbers {
			select {
			case <-ctx.Done():
				return
			case jobQueue <- port:
			}
		}
	}()
	workers.Wait()
	close(resultQueue)

	result := &Results{
		ConfigVersion: scanner.inventory.Version,
		ConfigSources: cloneStrings(scanner.inventory.Sources),
		Summary: Summary{
			PortsAttempted: len(portNumbers),
		},
	}
	var firstNetworkErr error
	for portResult := range resultQueue {
		if portResult.scanErr != nil && firstNetworkErr == nil {
			firstNetworkErr = portResult.scanErr
		}
		if portResult.Open {
			result.Summary.PortsOpen++
		}
		result.Summary.HTTPProbes += portResult.probeCount
		result.Summary.EndpointMatches += portResult.matchCount
		if portResult.Open || scanner.config.IncludeClosed {
			result.Ports = append(result.Ports, portResult)
		}
	}
	sort.Slice(result.Ports, func(i, j int) bool { return result.Ports[i].Port < result.Ports[j].Port })

	if result.Summary.PortsOpen == 0 {
		if firstNetworkErr == nil {
			firstNetworkErr = errors.New("all port probes were cancelled")
		}
		return zgrab2.TryGetScanStatus(firstNetworkErr), result, fmt.Errorf("no configured LLM ports open: %w", firstNetworkErr)
	}
	if scanner.config.SkipHTTP || result.Summary.EndpointMatches > 0 {
		return zgrab2.SCAN_SUCCESS, result, nil
	}
	return zgrab2.SCAN_PROTOCOL_ERROR, result, errors.New("open ports found, but no LLM endpoint matched")
}

func (scanner *Scanner) portsForTarget(target *zgrab2.ScanTarget) map[int][]PortCandidate {
	if target.Port == 0 {
		return scanner.ports
	}
	port := int(target.Port)
	candidates, ok := scanner.ports[port]
	if !ok {
		candidates = []PortCandidate{customPortCandidate(port)}
	}
	return map[int][]PortCandidate{port: candidates}
}

func (scanner *Scanner) scanPort(
	ctx context.Context,
	dialGroup *zgrab2.DialerGroup,
	client *http.Client,
	target *zgrab2.ScanTarget,
	port int,
	candidates []PortCandidate,
) PortResult {
	result := PortResult{
		Port:                port,
		Transport:           "tcp",
		FrameworkCandidates: candidates,
	}
	start := time.Now()
	err := scanner.withProbeTimeout(ctx, func(probeCtx context.Context) error {
		address := net.JoinHostPort(target.Host(), strconv.Itoa(port))
		conn, dialErr := dialGroup.L4Dialer(target)(probeCtx, "tcp", address)
		if dialErr != nil {
			return dialErr
		}
		zgrab2.CloseConnAndHandleError(conn)
		return nil
	})
	result.LatencyMS = time.Since(start).Milliseconds()
	result.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	result.Open = err == nil
	result.scanErr = err
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if scanner.config.SkipHTTP {
		return result
	}

	endpoints := scanner.endpointsForPort(candidates)
	// Built-in inventories retain mutating operations for documentation, but
	// default discovery scans must not execute them. Explicit --endpoints are
	// an operator opt-in and may use PUT, DELETE, or PATCH.
	for _, endpoint := range groupEndpoints(endpoints, scanner.customEndpoints) {
		for _, scheme := range scanner.schemesForPort(port) {
			if ctx.Err() != nil {
				return result
			}
			probe := scanner.probeHTTP(ctx, client, target, port, scheme, endpoint)
			result.probeCount++
			probe.FrameworkCandidates = candidates
			if probe.Matched {
				result.matchCount++
			}
			if scanner.config.OnlyMatches && !probe.Matched {
				continue
			}
			result.Endpoints = append(result.Endpoints, probe)
		}
	}
	return result
}

func (scanner *Scanner) endpointsForPort(candidates []PortCandidate) []EndpointSource {
	if scanner.customEndpoints {
		return scanner.endpoints
	}
	if scanner.config.EndpointScope == "all" {
		return scanner.endpoints
	}
	seenFrameworks := make(map[string]struct{})
	var out []EndpointSource
	for _, candidate := range candidates {
		if _, ok := seenFrameworks[candidate.Framework]; ok {
			continue
		}
		seenFrameworks[candidate.Framework] = struct{}{}
		out = append(out, scanner.byFramework[candidate.Framework]...)
	}
	return out
}

func (scanner *Scanner) schemesForPort(port int) []string {
	if len(scanner.schemes) > 0 && scanner.schemes[0] != "auto" {
		return scanner.schemes
	}
	switch port {
	case 443, 8443, 9443:
		return []string{"https", "http"}
	default:
		return []string{"http", "https"}
	}
}

func (scanner *Scanner) withProbeTimeout(ctx context.Context, probe func(context.Context) error) error {
	probeCtx, cancel := context.WithTimeout(ctx, scanner.config.ProbeTimeout)
	defer cancel()
	return probe(probeCtx)
}

func (scanner *Scanner) newHTTPClient(
	ctx context.Context,
	dialGroup *zgrab2.DialerGroup,
	target *zgrab2.ScanTarget,
) (*http.Client, func()) {
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		DialContext:       dialGroup.L4Dialer(target),
		DialTLSContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			l4Conn, err := dialGroup.L4Dialer(target)(dialCtx, network, address)
			if err != nil {
				return nil, err
			}
			tlsTarget := *target
			host, portText, splitErr := net.SplitHostPort(address)
			if splitErr == nil {
				if parsedPort, parseErr := strconv.Atoi(portText); parseErr == nil {
					tlsTarget.Port = uint(parsedPort)
				}
				if net.ParseIP(host) == nil {
					tlsTarget.Domain = host
				}
			}
			tlsConn, tlsErr := dialGroup.TLSWrapper(dialCtx, &tlsTarget, l4Conn)
			if tlsErr != nil {
				if tlsConn != nil {
					_ = tlsConn.Close()
				} else {
					_ = l4Conn.Close()
				}
				return nil, tlsErr
			}
			return tlsConn, nil
		},
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if deadline, ok := ctx.Deadline(); ok {
		client.Timeout = time.Until(deadline)
	}
	return client, transport.CloseIdleConnections
}

func (scanner *Scanner) probeHTTP(
	ctx context.Context,
	client *http.Client,
	target *zgrab2.ScanTarget,
	port int,
	scheme string,
	endpoint endpointGroup,
) HTTPProbeResult {
	fullURL := buildURL(scheme, target, port, endpoint.Path)
	result := HTTPProbeResult{
		Transport:       "tcp",
		Scheme:          scheme,
		Method:          endpoint.Method,
		Path:            endpoint.Path,
		URL:             fullURL,
		EndpointSources: endpoint.Sources,
	}
	start := time.Now()
	err := scanner.withProbeTimeout(ctx, func(probeCtx context.Context) error {
		var body io.Reader
		if methodHasBody(endpoint.Method) {
			body = strings.NewReader(scanner.config.POSTBody)
		}
		request, err := http.NewRequestWithContext(probeCtx, endpoint.Method, fullURL, body)
		if err != nil {
			return err
		}
		request.Header.Set("User-Agent", scanner.config.UserAgent)
		request.Header.Set("Accept", "application/json,text/plain,text/html,*/*")
		if methodHasBody(endpoint.Method) {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		defer response.Body.Close()

		bodyBytes, _ := io.ReadAll(io.LimitReader(response.Body, scanner.config.MaxBodyBytes+1))
		if int64(len(bodyBytes)) > scanner.config.MaxBodyBytes {
			bodyBytes = bodyBytes[:scanner.config.MaxBodyBytes]
		}
		sum := sha256.Sum256(bodyBytes)
		result.StatusCode = response.StatusCode
		result.ContentType = response.Header.Get("Content-Type")
		result.Server = response.Header.Get("Server")
		result.BodySHA256 = hex.EncodeToString(sum[:])
		result.BodyPreview = previewBody(bodyBytes)
		result.Title = extractTitle(bodyBytes)
		result.JSONFields = jsonFields(bodyBytes)
		result.Matched, result.MatchReason = classifyHTTP(response.StatusCode, result.ContentType, bodyBytes)
		return nil
	})
	result.LatencyMS = time.Since(start).Milliseconds()
	result.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	if err != nil {
		result.Error = err.Error()
	}
	return result
}

func groupEndpoints(endpoints []EndpointSource, allowMutatingMethods bool) []endpointGroup {
	groups := make(map[string]*endpointGroup)
	for _, endpoint := range endpoints {
		path := normalizePath(endpoint.Path)
		for _, method := range endpointScanMethods(endpoint.Method) {
			if !allowMutatingMethods && isMutatingHTTPMethod(method) {
				continue
			}
			key := method + " " + path
			group := groups[key]
			if group == nil {
				group = &endpointGroup{Method: method, Path: path}
				groups[key] = group
			}
			source := endpoint
			source.Method = method
			group.Sources = append(group.Sources, source)
		}
	}
	out := make([]endpointGroup, 0, len(groups))
	for _, group := range groups {
		sort.Slice(group.Sources, func(i, j int) bool {
			return group.Sources[i].Framework < group.Sources[j].Framework
		})
		out = append(out, *group)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path == out[j].Path {
			return out[i].Method < out[j].Method
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "DELETE", "PUT", "PATCH":
		return true
	default:
		return false
	}
}

func endpointScanMethods(method string) []string {
	method = normalizeMethod(method)
	if isDeferredProtocolMethod(method) {
		return nil
	}
	parts := strings.Split(method, "/")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		part = normalizeMethod(part)
		if part == "" || isDeferredProtocolMethod(part) {
			continue
		}
		if _, ok := seen[part]; ok {
			continue
		}
		seen[part] = struct{}{}
		out = append(out, part)
	}
	return out
}

func isDeferredProtocolMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "WS", "GRPC":
		return true
	default:
		return false
	}
}

func sortedPortNumbers(ports map[int][]PortCandidate) []int {
	out := make([]int, 0, len(ports))
	for port := range ports {
		out = append(out, port)
	}
	sort.Ints(out)
	return out
}

func buildURL(scheme string, target *zgrab2.ScanTarget, port int, path string) string {
	host := target.Domain
	if host == "" {
		host = target.IP.String()
	}
	return (&url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   path,
	}).String()
}

func methodHasBody(method string) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH":
		return true
	default:
		return false
	}
}

func classifyHTTP(status int, _ string, _ []byte) (bool, string) {
	if status == http.StatusOK {
		return true, "HTTP 200 response"
	}
	return false, ""
}

func previewBody(body []byte) string {
	text := strings.TrimSpace(string(body))
	text = strings.Map(func(char rune) rune {
		if char == '\n' || char == '\r' || char == '\t' {
			return ' '
		}
		if char < 32 {
			return -1
		}
		return char
	}, text)
	if len(text) > 600 {
		return text[:600]
	}
	return text
}

var (
	titlePattern      = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	whitespacePattern = regexp.MustCompile(`\s+`)
)

func extractTitle(body []byte) string {
	match := titlePattern.FindSubmatch(body)
	if len(match) < 2 {
		return ""
	}
	title := whitespacePattern.ReplaceAllString(strings.TrimSpace(string(match[1])), " ")
	if len(title) > 200 {
		return title[:200]
	}
	return title
}

func jsonFields(body []byte) []string {
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return nil
	}
	fields := make([]string, 0, 32)
	switch typed := value.(type) {
	case map[string]any:
		for key := range typed {
			fields = append(fields, key)
		}
	case []any:
		fields = append(fields, "[]")
	}
	sort.Strings(fields)
	if len(fields) > 32 {
		fields = fields[:32]
	}
	return fields
}
