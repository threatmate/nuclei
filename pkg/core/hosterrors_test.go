package core_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/ratelimit"
	"github.com/stretchr/testify/require"
)

const (
	hostErrorsInfo    = "info:\n  name: t\n  author: t\n  severity: info\n"
	hostErrorsPayload = "    payloads:\n      v: [\"1\", \"2\", \"3\"]\n    attack: batteringram\n"
)

// One closed web port must only stop requests to that port.
func TestClosedWebPortOnlySkipsThatPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	_, open, _ := net.SplitHostPort(listener.Addr().String())

	unused, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, closed, _ := net.SplitHostPort(unused.Addr().String())
	require.NoError(t, unused.Close())

	if conn, err := net.DialTimeout("tcp", "127.0.0.1:443", time.Second); err == nil {
		_ = conn.Close()
		t.Skip("needs port 443 closed on 127.0.0.1")
	}

	var mu sync.Mutex
	var seen []string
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
				mu.Lock()
				seen = append(seen, strings.SplitN(string(buf[:n]), " HTTP", 2)[0])
				mu.Unlock()
				_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}()
		}
	}()

	web := "http:\n  - method: GET\n    path: [\"{{BaseURL}}/web\"]\n"
	tests := []struct {
		name   string
		target string
		probed string
		first  string // meets the closed port
		second string // must still reach the open one
		want   string
	}{
		{
			name:   "tcp template on a bare host with 443 closed",
			target: "127.0.0.1",
			first:  "http:\n  - method: GET\n    path: [\"{{BaseURL}}/{{v}}\"]\n" + hostErrorsPayload,
			second: "tcp:\n  - host: [\"{{Hostname}}\"]\n    port: " + open + "\n    inputs:\n      - data: \"GET /tcp HTTP/1.0\\r\\n\\r\\n\"\n",
			want:   "GET /tcp",
		},
		{
			name:   "web template after another port of the host refused",
			target: "http://127.0.0.1:" + open,
			first:  "http:\n  - method: GET\n    path: [\"http://{{Host}}:" + closed + "/{{v}}\"]\n" + hostErrorsPayload,
			second: web,
			want:   "GET /web",
		},
		{
			name:   "web template on a host probed to http with 443 closed",
			target: "127.0.0.1",
			probed: "http://127.0.0.1:" + open,
			first:  "http:\n  - method: GET\n    path: [\"https://127.0.0.1/secure\"]\n",
			second: web,
			want:   "GET /web",
		},
	}

	for _, strategy := range []string{"template-spray", "host-spray"} {
		for _, tt := range tests {
			t.Run(strategy+"/"+tt.name, func(t *testing.T) {
				mu.Lock()
				seen = nil
				mu.Unlock()

				options := types.DefaultOptions()
				options.ExecutionId = strings.ReplaceAll(t.Name(), "/", "-")
				options.Retries = 0
				options.ScanStrategy = strategy
				testutils.Init(options)
				defer testutils.Cleanup(options)

				helper := input.NewHelper()
				if tt.probed != "" {
					probes, err := hybrid.New(hybrid.DefaultMemoryOptions)
					require.NoError(t, err)
					require.NoError(t, probes.Set(tt.target, []byte(tt.probed)))
					helper.InputsHTTP = probes
				}
				limiter := ratelimit.New(context.Background(), 1000, time.Second)
				defer limiter.Stop()
				executerOptions := &protocols.ExecutorOptions{
					Output:          testutils.NewMockOutputWriter(true),
					Options:         options,
					Progress:        &testutils.MockProgressClient{},
					Catalog:         disk.NewCatalog(t.TempDir()),
					RateLimiter:     limiter,
					HostErrorsCache: hosterrorscache.New(30, hosterrorscache.DefaultMaxHostsCount, nil),
					ResumeCfg:       types.NewResumeCfg(),
					Parser:          templates.NewParser(),
					InputHelper:     helper,
				}
				engine := core.New(options)
				engine.SetExecuterOptions(executerOptions)

				// one Execute per template, so the first is done before the second is checked
				for i, body := range []string{tt.first, tt.second} {
					path := filepath.Join(t.TempDir(), fmt.Sprintf("t%d.yaml", i))
					require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf("id: t%d\n%s%s    matchers:\n      - type: word\n        words: [\"ok\"]\n", i, hostErrorsInfo, body)), 0o600))
					template, err := templates.Parse(path, nil, executerOptions.Copy())
					require.NoError(t, err)
					engine.Execute(context.Background(), []*templates.Template{template}, provider.NewSimpleInputProviderWithUrls(options.ExecutionId, tt.target))
				}

				mu.Lock()
				defer mu.Unlock()
				require.Equal(t, []string{tt.want}, seen)
			})
		}
	}
}
