// Package dockerapi is a deliberately small Docker Engine API client: only
// the calls qfa needs, so it works through a restrictive socket proxy and
// keeps the dependency tree tiny.
package dockerapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const apiVersion = "v1.45"

// Client talks to a Docker daemon.
type Client struct {
	http *http.Client
	base string
}

// New accepts "unix:///var/run/docker.sock" or "tcp://host:port".
func New(host string) (*Client, error) {
	u, err := url.Parse(host)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "unix":
		path := u.Path
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}}
		return &Client{http: &http.Client{Transport: tr}, base: "http://docker/" + apiVersion}, nil
	case "tcp", "http":
		return &Client{http: &http.Client{}, base: "http://" + u.Host + "/" + apiVersion}, nil
	default:
		return nil, fmt.Errorf("dockerapi: unsupported host %q", host)
	}
}

// APIError is a non-2xx answer from the daemon.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("docker: %d: %s", e.Status, e.Message) }

// IsNotFound reports whether err is a 404 from the daemon.
func IsNotFound(err error) bool {
	ae, ok := err.(*APIError)
	return ok && ae.Status == http.StatusNotFound
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var m struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &m) != nil || m.Message == "" {
			m.Message = strings.TrimSpace(string(b))
		}
		return &APIError{Status: resp.StatusCode, Message: m.Message}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if w, ok := out.(io.Writer); ok {
		_, err = io.Copy(w, resp.Body)
		return err
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Ping checks connectivity.
func (c *Client) Ping(ctx context.Context) error {
	var buf bytes.Buffer
	return c.do(ctx, http.MethodGet, "/_ping", nil, &buf)
}

// Device maps a host device into a container.
type Device struct {
	PathOnHost        string `json:"PathOnHost"`
	PathInContainer   string `json:"PathInContainer"`
	CgroupPermissions string `json:"CgroupPermissions"`
}

// Mount is a bind mount. Unlike Binds, a missing source is an error
// instead of being silently created.
type Mount struct {
	Type     string `json:"Type"`
	Source   string `json:"Source"`
	Target   string `json:"Target"`
	ReadOnly bool   `json:"ReadOnly,omitempty"`
}

// Bind returns a bind Mount.
func Bind(src, dst string, ro bool) Mount {
	return Mount{Type: "bind", Source: src, Target: dst, ReadOnly: ro}
}

// HostConfig is the subset of the host configuration qfa uses.
type HostConfig struct {
	Binds       []string `json:"Binds,omitempty"`
	Mounts      []Mount  `json:"Mounts,omitempty"`
	Devices     []Device `json:"Devices,omitempty"`
	CapAdd      []string `json:"CapAdd,omitempty"`
	NetworkMode string   `json:"NetworkMode,omitempty"`
	Init        *bool    `json:"Init,omitempty"`
	// PortBindings publishes container ports ("80/tcp") on the host.
	PortBindings map[string][]PortBinding `json:"PortBindings,omitempty"`
}

// PortBinding is a host address and port a container port is published on.
type PortBinding struct {
	HostIP   string `json:"HostIp,omitempty"`
	HostPort string `json:"HostPort"`
}

// ContainerSpec is the body of a create request.
type ContainerSpec struct {
	Image       string            `json:"Image"`
	Entrypoint  []string          `json:"Entrypoint,omitempty"`
	Cmd         []string          `json:"Cmd,omitempty"`
	WorkingDir  string            `json:"WorkingDir,omitempty"`
	Env         []string          `json:"Env,omitempty"`
	Labels      map[string]string `json:"Labels,omitempty"`
	StopTimeout *int              `json:"StopTimeout,omitempty"`
	// ExposedPorts: the container ports PortBindings publish ("80/tcp").
	ExposedPorts map[string]struct{} `json:"ExposedPorts,omitempty"`
	HostConfig   HostConfig          `json:"HostConfig"`
}

// Create creates a container and returns its ID.
func (c *Client) Create(ctx context.Context, name string, spec ContainerSpec) (string, error) {
	var out struct {
		ID string `json:"Id"`
	}
	err := c.do(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(name), spec, &out)
	return out.ID, err
}

// PullIfMissing pulls an image when it is not present locally.
func (c *Client) PullIfMissing(ctx context.Context, image string) error {
	var info map[string]any
	err := c.do(ctx, http.MethodGet, "/images/"+url.PathEscape(image)+"/json", nil, &info)
	if err == nil {
		return nil
	}
	if !IsNotFound(err) {
		return err
	}
	ref, tag := image, "latest"
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		ref, tag = image[:i], image[i+1:]
	}
	var sink bytes.Buffer
	return c.do(ctx, http.MethodPost, "/images/create?fromImage="+url.QueryEscape(ref)+"&tag="+url.QueryEscape(tag), nil, &sink)
}

// ImageExists reports whether an image is present locally.
func (c *Client) ImageExists(ctx context.Context, image string) (bool, error) {
	var info map[string]any
	err := c.do(ctx, http.MethodGet, "/images/"+url.PathEscape(image)+"/json", nil, &info)
	if IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// Start starts a container.
func (c *Client) Start(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/containers/"+id+"/start", nil, nil)
}

// Stop asks a container to stop (SIGTERM) and kills it after timeout. A
// container that is not running is not an error.
func (c *Client) Stop(ctx context.Context, id string, timeout time.Duration) error {
	err := c.do(ctx, http.MethodPost, fmt.Sprintf("/containers/%s/stop?t=%d", id, int(timeout.Seconds())), nil, nil)
	if ae, ok := err.(*APIError); ok && ae.Status == http.StatusNotModified {
		return nil
	}
	return err
}

// Kill sends SIGKILL to a running container.
func (c *Client) Kill(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodPost, "/containers/"+id+"/kill", nil, nil)
	if ae, ok := err.(*APIError); ok && ae.Status == http.StatusConflict && strings.Contains(ae.Message, "is not running") {
		return nil
	}
	return err
}

// Wait blocks until the container exits and returns its exit code.
func (c *Client) Wait(ctx context.Context, id string) (int, error) {
	var out struct {
		StatusCode int `json:"StatusCode"`
		Error      *struct {
			Message string `json:"Message"`
		} `json:"Error"`
	}
	if err := c.do(ctx, http.MethodPost, "/containers/"+id+"/wait?condition=not-running", nil, &out); err != nil {
		return -1, err
	}
	if out.Error != nil && out.Error.Message != "" {
		return out.StatusCode, fmt.Errorf("docker wait: %s", out.Error.Message)
	}
	return out.StatusCode, nil
}

// Remove force-removes a container and its anonymous volumes.
func (c *Client) Remove(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/containers/"+id+"?force=true&v=true", nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// State is the runtime state of a container.
type State struct {
	Status     string    `json:"Status"`
	Running    bool      `json:"Running"`
	ExitCode   int       `json:"ExitCode"`
	StartedAt  time.Time `json:"StartedAt"`
	FinishedAt time.Time `json:"FinishedAt"`
	Image      string    `json:"-"` // the container's image (Config.Image)
	// IP: the container's address on its Docker network.
	IP string `json:"-"`
}

// Inspect returns a container's state.
func (c *Client) Inspect(ctx context.Context, id string) (*State, error) {
	var out struct {
		State  State `json:"State"`
		Config struct {
			Image string `json:"Image"`
		} `json:"Config"`
		Net struct {
			IP       string `json:"IPAddress"`
			Networks map[string]struct {
				IP string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := c.do(ctx, http.MethodGet, "/containers/"+id+"/json", nil, &out); err != nil {
		return nil, err
	}
	out.State.Image = out.Config.Image
	out.State.IP = out.Net.IP
	for _, n := range out.Net.Networks {
		if out.State.IP == "" {
			out.State.IP = n.IP
		}
	}
	return &out.State, nil
}

// Stats is a container's resource use.
type Stats struct {
	CPUPercent float64 `json:"cpu_percent"` // of one CPU: 250 = two and a half CPUs busy
	MemBytes   uint64  `json:"mem_bytes"`   // without the page cache
	MemLimit   uint64  `json:"mem_limit"`
	// NetRx and NetTx: bytes through the container's interfaces since it
	// started (a VM's guest traffic goes through them).
	NetRx uint64 `json:"net_rx_bytes"`
	NetTx uint64 `json:"net_tx_bytes"`
}

// Stats samples a running container's CPU and memory use (Docker takes two
// samples about a second apart).
func (c *Client) Stats(ctx context.Context, id string) (*Stats, error) {
	var raw struct {
		CPU struct {
			Usage struct {
				Total uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			System uint64 `json:"system_cpu_usage"`
			Online uint64 `json:"online_cpus"`
		} `json:"cpu_stats"`
		PreCPU struct {
			Usage struct {
				Total uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			System uint64 `json:"system_cpu_usage"`
		} `json:"precpu_stats"`
		Mem struct {
			Usage uint64            `json:"usage"`
			Limit uint64            `json:"limit"`
			Stats map[string]uint64 `json:"stats"`
		} `json:"memory_stats"`
		Networks map[string]struct {
			Rx uint64 `json:"rx_bytes"`
			Tx uint64 `json:"tx_bytes"`
		} `json:"networks"`
	}
	if err := c.do(ctx, http.MethodGet, "/containers/"+id+"/stats?stream=false", nil, &raw); err != nil {
		return nil, err
	}
	st := &Stats{MemBytes: raw.Mem.Usage, MemLimit: raw.Mem.Limit}
	for _, n := range raw.Networks {
		st.NetRx += n.Rx
		st.NetTx += n.Tx
	}
	if cache, ok := raw.Mem.Stats["inactive_file"]; ok && cache < st.MemBytes {
		st.MemBytes -= cache
	}
	cpu := float64(raw.CPU.Usage.Total) - float64(raw.PreCPU.Usage.Total)
	sys := float64(raw.CPU.System) - float64(raw.PreCPU.System)
	if cpu > 0 && sys > 0 {
		st.CPUPercent = cpu / sys * float64(max(raw.CPU.Online, 1)) * 100
	}
	return st, nil
}

// Summary is an entry of a container listing.
type Summary struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
}

// ListByLabel lists all containers (running or not) carrying label.
func (c *Client) ListByLabel(ctx context.Context, label string) ([]Summary, error) {
	f, _ := json.Marshal(map[string][]string{"label": {label}})
	var out []Summary
	err := c.do(ctx, http.MethodGet, "/containers/json?all=1&filters="+url.QueryEscape(string(f)), nil, &out)
	return out, err
}

// Logs returns the last tail lines of a non-TTY container's output.
func (c *Client) Logs(ctx context.Context, id string, tail int) (string, error) {
	var raw bytes.Buffer
	if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/containers/%s/logs?stdout=1&stderr=1&tail=%d", id, tail), nil, &raw); err != nil {
		return "", err
	}
	// Demultiplex: 8-byte header (stream, 0,0,0, uint32 size) per frame.
	b := raw.Bytes()
	var out strings.Builder
	for len(b) >= 8 {
		n := int(binary.BigEndian.Uint32(b[4:8]))
		if 8+n > len(b) {
			break
		}
		out.Write(b[8 : 8+n])
		b = b[8+n:]
	}
	if out.Len() == 0 {
		return raw.String(), nil
	}
	return out.String(), nil
}
