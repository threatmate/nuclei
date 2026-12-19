package core_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/projectdiscovery/ratelimit"
	"github.com/stretchr/testify/require"
)

const (
	hostErrorsMatcher = "    matchers:\n      - type: word\n        words: [\"ok\"]\n"
	hostErrorsPayload = "    payloads:\n      v: [\"1\", \"2\", \"3\"]\n    attack: batteringram\n"
)

var scanStrategies = []string{"template-spray", "host-spray"}

func webTemplate(path string) string {
	return "http:\n  - method: GET\n    path: [\"" + path + "\"]\n" + hostErrorsMatcher
}

func tcpTemplate(port, path string) string {
	return "tcp:\n  - host: [\"{{Hostname}}\"]\n    port: " + port + "\n    inputs:\n      - data: \"GET " + path + " HTTP/1.0\\r\\n\\r\\n\"\n" + hostErrorsMatcher
}

// requestLog is a web server that remembers the requests it got.
type requestLog struct {
	port string
	mu   sync.Mutex
	seen []string
}

func newRequestLog(t *testing.T) *requestLog {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	server := &requestLog{}
	_, server.port, _ = net.SplitHostPort(listener.Addr().String())
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				server.mu.Lock()
				server.seen = append(server.seen, strings.SplitN(string(buf[:n]), " HTTP", 2)[0])
				server.mu.Unlock()
				_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}()
		}
	}()
	return server
}

func (s *requestLog) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.seen...)
}

// hostErrorsRig is an engine with a host errors cache and one target.
type hostErrorsRig struct {
	t       *testing.T
	engine  *core.Engine
	cache   *hosterrorscache.Cache
	options *protocols.ExecutorOptions
	target  *provider.SimpleInputProvider
	count   int
}

// probed is the URL an http probe found for the target, if any.
func newHostErrorsRig(t *testing.T, strategy, target, probed string) *hostErrorsRig {
	options := types.DefaultOptions()
	options.ExecutionId = strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
	options.Retries = 0
	options.ScanStrategy = strategy
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	helper := input.NewHelper()
	if probed != "" {
		probes, err := hybrid.New(hybrid.DefaultMemoryOptions)
		require.NoError(t, err)
		require.NoError(t, probes.Set(target, []byte(probed)))
		helper.InputsHTTP = probes
	}
	limiter := ratelimit.New(context.Background(), 1000, time.Second)
	t.Cleanup(limiter.Stop)
	cache := hosterrorscache.New(3, hosterrorscache.DefaultMaxHostsCount, nil)
	rig := &hostErrorsRig{
		t:      t,
		engine: core.New(options),
		cache:  cache,
		options: &protocols.ExecutorOptions{
			Output:          testutils.NewMockOutputWriter(true),
			Options:         options,
			Progress:        &testutils.MockProgressClient{},
			Catalog:         disk.NewCatalog(t.TempDir()),
			RateLimiter:     limiter,
			HostErrorsCache: cache,
			ResumeCfg:       types.NewResumeCfg(),
			Parser:          templates.NewParser(),
			InputHelper:     helper,
		},
		target: provider.NewSimpleInputProviderWithUrls(options.ExecutionId, target),
	}
	rig.engine.SetExecuterOptions(rig.options)
	return rig
}

func (r *hostErrorsRig) template(body string) *templates.Template {
	r.count++
	path := filepath.Join(r.t.TempDir(), fmt.Sprintf("t%d.yaml", r.count))
	content := fmt.Sprintf("id: t%d\ninfo:\n  name: t\n  author: t\n  severity: info\n%s", r.count, body)
	require.NoError(r.t, os.WriteFile(path, []byte(content), 0o600))
	template, err := templates.Parse(path, nil, r.options.Copy())
	require.NoError(r.t, err)
	return template
}

func (r *hostErrorsRig) workflow(body string) *templates.Template {
	step := r.template(body)
	options := r.options.Copy()
	options.ProtocolType = templateTypes.WorkflowProtocol
	workflow := &workflows.Workflow{Options: options, Workflows: []*workflows.WorkflowTemplate{{
		Template:  step.ID,
		Executers: []*workflows.ProtocolExecuterPair{{Executer: step.Executer, Options: options, TemplateType: step.Type()}},
	}}}
	template := &templates.Template{ID: "workflow", CompiledWorkflow: workflow}
	template.Options = options
	template.Workflow.Workflows = workflow.Workflows
	return template
}

func (r *hostErrorsRig) execute(list ...*templates.Template) {
	r.engine.Execute(context.Background(), list, r.target)
}

func (r *hostErrorsRig) fail(address string, err error) {
	r.cache.MarkFailedOrRemove("http", contextargs.NewWithInput(context.Background(), address), err)
}

func (r *hostErrorsRig) dead(address string) bool {
	return r.cache.Check("http", contextargs.NewWithInput(context.Background(), address))
}

// One closed web port must only stop requests to that port.
func TestClosedWebPortOnlySkipsThatPort(t *testing.T) {
	unused, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, closed, _ := net.SplitHostPort(unused.Addr().String())
	require.NoError(t, unused.Close())

	tests := []struct {
		name    string
		target  string // OPEN stands for the open port
		probed  string
		first   string // meets the closed port
		second  string // must still reach the open one
		want    string
		uses443 bool
	}{
		{
			name:    "tcp template on a bare host with 443 closed",
			target:  "127.0.0.1",
			first:   webTemplate("{{BaseURL}}/{{v}}") + hostErrorsPayload,
			second:  tcpTemplate("OPEN", "/tcp"),
			want:    "GET /tcp",
			uses443: true,
		},
		{
			name:   "web template after another port of the host refused",
			target: "http://127.0.0.1:OPEN",
			first:  webTemplate("http://{{Host}}:"+closed+"/{{v}}") + hostErrorsPayload,
			second: webTemplate("{{BaseURL}}/web"),
			want:   "GET /web",
		},
		{
			name:    "web template on a host probed to http with 443 closed",
			target:  "127.0.0.1",
			probed:  "http://127.0.0.1:OPEN",
			first:   webTemplate("https://127.0.0.1/secure"),
			second:  webTemplate("{{BaseURL}}/web"),
			want:    "GET /web",
			uses443: true,
		},
	}

	for _, strategy := range scanStrategies {
		for _, tt := range tests {
			t.Run(strategy+"/"+tt.name, func(t *testing.T) {
				if tt.uses443 {
					if conn, err := net.DialTimeout("tcp", "127.0.0.1:443", time.Second); err == nil {
						_ = conn.Close()
						t.Skip("needs port 443 closed on 127.0.0.1")
					}
				}
				server := newRequestLog(t)
				open := strings.NewReplacer("OPEN", server.port)
				rig := newHostErrorsRig(t, strategy, open.Replace(tt.target), open.Replace(tt.probed))

				// one Execute per template, so the first is done before the second is checked
				rig.execute(rig.template(tt.first))
				rig.execute(rig.template(open.Replace(tt.second)))

				require.Equal(t, []string{tt.want}, server.requests())
			})
		}
	}
}

type countingExecuter struct{ runs atomic.Int32 }

func (c *countingExecuter) Compile() error { return nil }
func (c *countingExecuter) Requests() int  { return 1 }
func (c *countingExecuter) Execute(*scan.ScanContext) (bool, error) {
	c.runs.Add(1)
	return false, nil
}
func (c *countingExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	c.runs.Add(1)
	return nil, nil
}

// Templates that load the dead web port are skipped, and one skip does not end
// the host's scan.
func TestDeadWebPortSkipsWebTemplatesOnly(t *testing.T) {
	for _, strategy := range scanStrategies {
		t.Run(strategy, func(t *testing.T) {
			server := newRequestLog(t)
			rig := newHostErrorsRig(t, strategy, "127.0.0.1", "")
			for range 3 {
				rig.fail("127.0.0.1", errors.New("connection refused"))
			}
			require.True(t, rig.dead("127.0.0.1"))

			web := rig.template("flow: http(1)\n" + webTemplate("{{BaseURL}}/a"))
			webRuns := &countingExecuter{}
			web.Executer = webRuns

			browser := rig.template(webTemplate("{{BaseURL}}/b"))
			browser.RequestsHTTP, browser.RequestsHeadless = nil, []*headless.Request{{}}
			browserRuns := &countingExecuter{}
			browser.Executer = browserRuns

			rig.execute(web, browser, rig.template(tcpTemplate(server.port, "/tcp")))

			require.Zero(t, webRuns.runs.Load(), "web template")
			require.Zero(t, browserRuns.runs.Load(), "headless template")
			require.Equal(t, []string{"GET /tcp"}, server.requests())
		})
	}
}

// Checking a probed target must not change the target the other templates get.
func TestHostErrorsCheckKeepsTarget(t *testing.T) {
	for _, strategy := range scanStrategies {
		t.Run(strategy, func(t *testing.T) {
			web, other := newRequestLog(t), newRequestLog(t)
			rig := newHostErrorsRig(t, strategy, "127.0.0.1", "http://127.0.0.1:"+web.port)

			rig.execute(rig.template(webTemplate("{{BaseURL}}/web")))
			rig.execute(rig.template(tcpTemplate(other.port, "/tcp")))

			require.Equal(t, []string{"GET /web"}, web.requests())
			require.Equal(t, []string{"GET /tcp"}, other.requests())
		})
	}
}

// An answer on one port must not clear the errors counted for another.
func TestSuccessKeepsOtherPortErrors(t *testing.T) {
	page := webTemplate("{{BaseURL}}/a")
	tests := map[string]func(rig *hostErrorsRig) []*templates.Template{
		"single": func(rig *hostErrorsRig) []*templates.Template { return []*templates.Template{rig.template(page)} },
		"cluster": func(rig *hostErrorsRig) []*templates.Template {
			return []*templates.Template{rig.template(page), rig.template(page)}
		},
		"cluster with callback": func(rig *hostErrorsRig) []*templates.Template {
			rig.engine.Callback = func(*output.ResultEvent) {}
			return []*templates.Template{rig.template(page), rig.template(page)}
		},
		"workflow": func(rig *hostErrorsRig) []*templates.Template { return []*templates.Template{rig.workflow(page)} },
	}
	for name, list := range tests {
		t.Run(name, func(t *testing.T) {
			server := newRequestLog(t)
			rig := newHostErrorsRig(t, "template-spray", "127.0.0.1", "http://127.0.0.1:"+server.port)
			timeout := errors.New("i/o timeout")
			rig.fail("127.0.0.1", timeout)
			rig.fail("127.0.0.1", timeout)

			rig.execute(list(rig)...)
			require.Equal(t, []string{"GET /a"}, server.requests())

			require.False(t, rig.dead("127.0.0.1"))
			rig.fail("127.0.0.1", timeout)
			require.True(t, rig.dead("127.0.0.1"), "the third error in a row reaches the limit")
		})
	}
}

// A scan without a host errors cache skips nothing.
func TestNoHostErrorsCache(t *testing.T) {
	server := newRequestLog(t)
	rig := newHostErrorsRig(t, "host-spray", "http://127.0.0.1:"+server.port, "")
	rig.options.HostErrorsCache = nil

	rig.execute(rig.template(webTemplate("{{BaseURL}}/a")))

	require.Equal(t, []string{"GET /a"}, server.requests())
}
