// Package extension loads versioned, local JSON process plugins for the gateway.
package extension

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Plugin describes a local executable and its management API metadata.
type Plugin struct {
	ID, DisplayName, Description string
	APIVersion                   int
	path                         string
}

// Failure identifies a plugin that could not be loaded, without exposing paths.
type Failure struct {
	Source  string `json:"source"`
	Message string `json:"message"`
}

// Registry is immutable after startup. Each plugin type has its own process budget.
type Registry struct {
	Plugins  []Plugin
	Failures []Failure
	slots    chan struct{}
}

var pluginID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Load scans trusted, operator-managed manifests. ID.plugin.json and its
// matching executable must be regular files in the same directory.
func Load(dir string, reserved ...string) Registry {
	r := Registry{Failures: []Failure{}, slots: make(chan struct{}, 4)}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		r.Failures = append(r.Failures, Failure{filepath.Base(dir), "无法读取插件目录"})
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".plugin.json") {
			continue
		}
		p, ok := readPlugin(dir, name)
		if !ok || slices.Contains(reserved, p.ID) {
			r.Failures = append(r.Failures, Failure{name, "请检查插件 ID、版本、显示名称及同名可执行文件"})
			continue
		}
		r.Plugins = append(r.Plugins, p)
	}
	return r
}

func readPlugin(dir, name string) (Plugin, bool) {
	var p Plugin
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
		return p, false
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &p) != nil || !pluginID.MatchString(p.ID) || p.ID+".plugin.json" != name || p.APIVersion != 1 {
		return p, false
	}
	if p.DisplayName == "" {
		p.DisplayName = p.ID
	}
	if strings.ContainsRune(p.DisplayName+p.Description, 0) || utf8.RuneCountInString(p.DisplayName) > 120 {
		return p, false
	}
	p.path, err = filepath.Abs(filepath.Join(dir, p.ID))
	if err != nil {
		return p, false
	}
	if runtime.GOOS == "windows" {
		p.path += ".exe"
	}
	info, err = os.Lstat(p.path)
	return p, err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode()&0111 != 0)
}

// Find resolves only installed third-party IDs, never request-provided paths.
func (r Registry) Find(id string) (Plugin, bool) {
	for _, p := range r.Plugins {
		if p.ID == id {
			return p, true
		}
	}
	return Plugin{}, false
}

type output struct{ data bytes.Buffer }

func (o *output) Write(b []byte) (int, error) {
	if o.data.Len()+len(b) > 64<<10 {
		return 0, io.ErrShortBuffer
	}
	return o.data.Write(b)
}

// Call exchanges one JSON value in each direction. Secrets travel only over
// stdin. The child receives no gateway environment, arguments, or shared log.
func (r Registry) Call(ctx context.Context, p Plugin, request, response any) error {
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		return errors.New("plugin capacity exceeded")
	}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	var out output
	cmd := exec.CommandContext(ctx, p.path)
	cmd.Dir = filepath.Dir(p.path)
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(append(data, '\n'))
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := runPlugin(cmd); err != nil {
		return err
	}
	return json.Unmarshal(out.data.Bytes(), response)
}
