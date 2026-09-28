package llm

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zmap/zgrab2"
)

func TestBuiltinInventory(t *testing.T) {
	config := builtinDefault()
	if got, want := len(config.Frameworks), 15; got != want {
		t.Fatalf("framework count = %d, want %d", got, want)
	}
	expectedPorts := map[string][]int{
		"vLLM":                   {8000},
		"llama.cpp":              {8080},
		"GPT4All":                {4891},
		"Llamafile":              {8080},
		"Ollama":                 {11434},
		"AnythingLLM":            {3001},
		"Ray Serve":              {8000, 8265, 9000},
		"Open WebUI":             {3000, 8080},
		"Jan":                    {1337},
		"NextChat":               {3000},
		"ComfyUI":                {8188},
		"Gradio":                 {100, 7860},
		"Text Generation Web UI": {5000, 7860},
		"Jupyter Notebook":       {8888},
		"FastAPI / Swagger UI":   {8000, 8080},
	}
	uniquePorts := make(map[int]struct{})
	uniqueMethodPaths := make(map[string]struct{})
	portRows := 0
	endpointRows := 0
	for _, framework := range config.Frameworks {
		if !reflect.DeepEqual(framework.OfficialPorts, expectedPorts[framework.Name]) {
			t.Errorf("%s official ports = %v, want %v", framework.Name, framework.OfficialPorts, expectedPorts[framework.Name])
		}
		portRows += len(framework.Ports)
		endpointRows += len(framework.Endpoints)
		for _, port := range framework.Ports {
			if !port.Official {
				t.Errorf("%s has non-official built-in port %d", framework.Name, port.Port)
			}
			uniquePorts[port.Port] = struct{}{}
		}
		for _, endpoint := range framework.Endpoints {
			if endpoint.Path == "/health" {
				t.Errorf("%s unexpectedly contains excluded default path /health", framework.Name)
			}
			uniqueMethodPaths[endpoint.Method+" "+endpoint.Path] = struct{}{}
		}
	}
	if got, want := portRows, 21; got != want {
		t.Errorf("framework-port rows = %d, want %d", got, want)
	}
	if got, want := len(uniquePorts), 14; got != want {
		t.Errorf("unique ports = %d, want %d", got, want)
	}
	if got, want := endpointRows, 198; got != want {
		t.Errorf("framework-endpoint rows = %d, want %d", got, want)
	}
	if got, want := len(uniqueMethodPaths), 122; got != want {
		t.Errorf("unique method+path count = %d, want %d", got, want)
	}
}

func TestScannerHTTPMatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/tags" {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Server", "test-ollama")
		_, _ = writer.Write([]byte(`{"models":[]}`))
	}))
	defer server.Close()

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portText, err := net.SplitHostPort(parsedURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	flags := &Flags{
		BaseFlags: zgrab2.BaseFlags{
			Name:           "llm",
			ConnectTimeout: time.Second,
			TargetTimeout:  5 * time.Second,
		},
		PortPreset:           "all",
		Ports:                strconv.Itoa(port),
		Endpoints:            "GET:/api/tags",
		Schemes:              "http",
		EndpointScope:        "port",
		MaxBodyBytes:         8192,
		POSTBody:             "{}",
		UserAgent:            "llm-test",
		ProbeTimeout:         time.Second,
		PerTargetConcurrency: 1,
	}
	scanner := &Scanner{}
	scanner.InitBaseScanner("llm")
	if err := scanner.Init(flags); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	dialGroup, err := scanner.GetDialerGroupConfig().GetDefaultDialerGroupFromConfig()
	if err != nil {
		t.Fatalf("dialer group error = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, rawResult, scanErr := scanner.Scan(ctx, dialGroup, &zgrab2.ScanTarget{
		IP: net.ParseIP("127.0.0.1"),
	})
	if scanErr != nil {
		t.Fatalf("Scan() error = %v", scanErr)
	}
	if status != zgrab2.SCAN_SUCCESS {
		t.Fatalf("Scan() status = %s, want success", status)
	}
	result, ok := rawResult.(*Results)
	if !ok {
		t.Fatalf("result type = %T, want *Results", rawResult)
	}
	if got, want := result.Summary, (Summary{PortsAttempted: 1, PortsOpen: 1, HTTPProbes: 1, EndpointMatches: 1}); got != want {
		t.Fatalf("summary = %+v, want %+v", got, want)
	}
	if len(result.Ports) != 1 || len(result.Ports[0].Endpoints) != 1 {
		t.Fatalf("unexpected port results: %+v", result.Ports)
	}
	probe := result.Ports[0].Endpoints[0]
	if probe.StatusCode != http.StatusOK || !probe.Matched {
		t.Fatalf("probe = %+v", probe)
	}
	if !reflect.DeepEqual(probe.JSONFields, []string{"models"}) {
		t.Errorf("JSON fields = %v", probe.JSONFields)
	}
	if got, want := probe.Server, "test-ollama"; got != want {
		t.Errorf("server = %q, want %q", got, want)
	}
}

func TestScannerEveryBuiltinFramework(t *testing.T) {
	tests := []struct {
		framework string
		method    string
		path      string
		body      string
	}{
		{framework: "vLLM", method: "GET", path: "/v1/models", body: `{"object":"list","data":[]}`},
		{framework: "llama.cpp", method: "GET", path: "/v1/models", body: `{"object":"list","data":[]}`},
		{framework: "GPT4All", method: "GET", path: "/v1/models", body: `{"object":"list","data":[]}`},
		{framework: "Llamafile", method: "GET", path: "/v1/models", body: `{"object":"list","data":[]}`},
		{framework: "Ollama", method: "GET", path: "/api/tags", body: `{"models":[]}`},
		{framework: "AnythingLLM", method: "GET", path: "/api/docs", body: `<title>AnythingLLM API Documentation</title>`},
		{framework: "Ray Serve", method: "GET", path: "/api/serve/applications", body: `{"applications":{}}`},
		{framework: "Open WebUI", method: "GET", path: "/", body: `<title>Open WebUI</title>`},
		{framework: "Jan", method: "GET", path: "/v1/models", body: `{"object":"list","data":[]}`},
		{framework: "NextChat", method: "GET", path: "/api/config", body: `{"needCode":false}`},
		{framework: "ComfyUI", method: "GET", path: "/system_stats", body: `{"system":{},"devices":[]}`},
		{framework: "Gradio", method: "GET", path: "/gradio_api/info", body: `{"named_endpoints":{}}`},
		{framework: "Text Generation Web UI", method: "GET", path: "/v1/internal/model/list", body: `{"model_names":[]}`},
		{framework: "Jupyter Notebook", method: "GET", path: "/api", body: `{"version":"7.0.0"}`},
		{framework: "FastAPI / Swagger UI", method: "GET", path: "/openapi.json", body: `{"openapi":"3.1.0","paths":{}}`},
	}

	for _, test := range tests {
		t.Run(test.framework, func(t *testing.T) {
			var expectedProbeSeen atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method != test.method || request.URL.Path != test.path {
					http.NotFound(writer, request)
					return
				}
				expectedProbeSeen.Store(true)
				writer.Header().Set("Content-Type", "application/json")
				_, _ = writer.Write([]byte(test.body))
			}))
			defer server.Close()

			parsedURL, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			_, portText, err := net.SplitHostPort(parsedURL.Host)
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatal(err)
			}

			flags := &Flags{
				BaseFlags: zgrab2.BaseFlags{
					Name:           "llm",
					ConnectTimeout: time.Second,
					TargetTimeout:  10 * time.Second,
				},
				PortPreset:           "all",
				Ports:                portText,
				Frameworks:           test.framework,
				Schemes:              "http",
				EndpointScope:        "all",
				MaxBodyBytes:         8192,
				POSTBody:             "{}",
				UserAgent:            "llm-framework-test",
				ProbeTimeout:         time.Second,
				PerTargetConcurrency: 1,
			}
			scanner := &Scanner{}
			scanner.InitBaseScanner("llm")
			if err := scanner.Init(flags); err != nil {
				t.Fatalf("Init() error = %v", err)
			}
			dialGroup, err := scanner.GetDialerGroupConfig().GetDefaultDialerGroupFromConfig()
			if err != nil {
				t.Fatalf("dialer group error = %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			status, rawResult, scanErr := scanner.Scan(ctx, dialGroup, &zgrab2.ScanTarget{
				IP: net.ParseIP("127.0.0.1"),
			})
			if scanErr != nil {
				t.Fatalf("Scan() error = %v", scanErr)
			}
			if status != zgrab2.SCAN_SUCCESS {
				t.Fatalf("Scan() status = %s, want success", status)
			}
			result, ok := rawResult.(*Results)
			if !ok {
				t.Fatalf("result type = %T, want *Results", rawResult)
			}
			if !expectedProbeSeen.Load() {
				t.Fatalf("configured endpoint %s %s was not probed", test.method, test.path)
			}
			if result.Summary.EndpointMatches == 0 {
				t.Fatalf("summary = %+v, want at least one endpoint match", result.Summary)
			}
			if got := result.Ports[0].Port; got != port {
				t.Fatalf("scanned port = %d, want %d", got, port)
			}
		})
	}
}

func TestInputPortOverridesConfiguredPorts(t *testing.T) {
	scanner := &Scanner{
		ports: map[int][]PortCandidate{
			8000: {{Framework: "vLLM", Port: 8000}},
		},
	}
	got := scanner.portsForTarget(&zgrab2.ScanTarget{Port: 11434})
	if len(got) != 1 || len(got[11434]) != 1 {
		t.Fatalf("portsForTarget() = %#v", got)
	}
	if got[11434][0].Framework != "custom" {
		t.Fatalf("candidate = %+v, want custom", got[11434][0])
	}
}

func TestGroupEndpointsDefaultDisablesMutatingAndDeferredMethods(t *testing.T) {
	groups := groupEndpoints([]EndpointSource{
		{Framework: "combo", Method: "GET/POST", Path: "/combo"},
		{Framework: "multi", Method: "GET/PUT/POST/DELETE", Path: "/multi"},
		{Framework: "patch", Method: "PATCH", Path: "/settings"},
		{Framework: "ws", Method: "WS", Path: "/ws"},
		{Framework: "grpc", Method: "GRPC", Path: "/grpc"},
	}, false)
	var got []string
	for _, group := range groups {
		got = append(got, group.Method+" "+group.Path)
		for _, source := range group.Sources {
			if source.Method != group.Method {
				t.Fatalf("endpoint source method = %q, want expanded method %q", source.Method, group.Method)
			}
		}
	}
	want := []string{
		"GET /combo",
		"POST /combo",
		"GET /multi",
		"POST /multi",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("groupEndpoints() = %v, want %v", got, want)
	}
}

func TestGroupEndpointsExplicitlyAllowsMutatingMethods(t *testing.T) {
	groups := groupEndpoints([]EndpointSource{
		{Framework: "manual", Method: "DELETE", Path: "/resource"},
		{Framework: "manual", Method: "PUT", Path: "/resource"},
		{Framework: "manual", Method: "PATCH", Path: "/resource"},
	}, true)
	var got []string
	for _, group := range groups {
		got = append(got, group.Method+" "+group.Path)
	}
	want := []string{
		"DELETE /resource",
		"PATCH /resource",
		"PUT /resource",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("groupEndpoints() = %v, want %v", got, want)
	}
}

func TestBuiltinDefaultEndpointMethodsAreReadOnly(t *testing.T) {
	groups := groupEndpoints(builtinDefault().endpointSources(), false)
	methodCounts := make(map[string]int)
	for _, group := range groups {
		methodCounts[group.Method]++
		if isMutatingHTTPMethod(group.Method) {
			t.Fatalf("default endpoint group contains mutating method: %s %s", group.Method, group.Path)
		}
	}
	if got, want := len(groups), 107; got != want {
		t.Fatalf("default endpoint groups = %d, want %d", got, want)
	}
	if got, want := methodCounts["GET"], 54; got != want {
		t.Errorf("default GET groups = %d, want %d", got, want)
	}
	if got, want := methodCounts["POST"], 53; got != want {
		t.Errorf("default POST groups = %d, want %d", got, want)
	}
}

func TestClassifyHTTP(t *testing.T) {
	tests := []struct {
		status  int
		body    string
		matched bool
	}{
		{status: http.StatusOK, matched: true},
		{status: http.StatusNoContent, matched: false},
		{status: http.StatusFound, matched: false},
		{status: http.StatusUnauthorized, matched: false},
		{status: http.StatusForbidden, matched: false},
		{status: http.StatusBadRequest, matched: false},
		{status: http.StatusMethodNotAllowed, matched: false},
		{status: http.StatusNotFound, body: "<title>Ollama</title>", matched: false},
		{status: http.StatusNotFound, body: "not found", matched: false},
	}
	for _, test := range tests {
		t.Run(fmt.Sprintf("%d-%s", test.status, test.body), func(t *testing.T) {
			matched, _ := classifyHTTP(test.status, "", []byte(test.body))
			if matched != test.matched {
				t.Errorf("classifyHTTP() = %t, want %t", matched, test.matched)
			}
		})
	}
}
