// Package timeline builds a VM's debugging session as one timeline: the
// agents' tool calls (from the audit log, so it survives restarts) and the
// VM's events (crashes, lifecycle, snapshots), for a human to review what
// happened, in Markdown, self-contained HTML or JSON.
package timeline

import (
	"bufio"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"qfa/internal/events"
	"qfa/internal/vmm"
)

// Item is one line of the timeline.
type Item struct {
	Time       time.Time `json:"time"`
	Kind       string    `json:"kind"` // call | event
	Name       string    `json:"name"` // tool, or event type
	Class      string    `json:"class,omitempty"`
	Summary    string    `json:"summary,omitempty"`
	Error      string    `json:"error,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	Session    string    `json:"session,omitempty"`
}

// Timeline is a VM's session.
type Timeline struct {
	VM        vmm.Meta       `json:"vm"`
	Generated time.Time      `json:"generated"`
	Items     []Item         `json:"items"`
	Calls     int            `json:"calls"`
	Errors    int            `json:"errors"`
	Crashes   int            `json:"crashes"`
	Tools     map[string]int `json:"tools"`
	Sessions  []string       `json:"sessions,omitempty"`
}

type auditEntry struct {
	Time       time.Time       `json:"time"`
	Tool       string          `json:"tool"`
	Session    string          `json:"session"`
	Args       json.RawMessage `json:"args"`
	OK         bool            `json:"ok"`
	Error      string          `json:"error"`
	DurationMS int64           `json:"duration_ms"`
}

// Build reads the audit log files (oldest first, see audit.Files) for the
// calls about vm (by vm_id, and the vm_create that made it) and merges them
// with its events.
func Build(auditFiles []string, meta vmm.Meta, evs []events.Event) (*Timeline, error) {
	t := &Timeline{VM: meta, Generated: time.Now().UTC(), Tools: map[string]int{}, Items: []Item{}}
	sessions := map[string]bool{}
	for _, p := range auditFiles {
		t.readAudit(p, meta, sessions)
	}
	for _, e := range evs {
		it := Item{Time: e.Time, Kind: "event", Name: e.Type, Class: e.Class, Summary: e.Detail}
		if it.Summary == "" && len(e.Data) > 0 {
			b, _ := json.Marshal(e.Data)
			it.Summary = string(b)
		}
		if e.Class == events.ClassCrash {
			t.Crashes++
		}
		t.Items = append(t.Items, it)
	}
	sort.SliceStable(t.Items, func(i, j int) bool { return t.Items[i].Time.Before(t.Items[j].Time) })
	for s := range sessions {
		t.Sessions = append(t.Sessions, s)
	}
	sort.Strings(t.Sessions)
	return t, nil
}

// readAudit adds the calls about the VM in one audit file.
func (t *Timeline) readAudit(path string, meta vmm.Meta, sessions map[string]bool) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := sc.Bytes()
		// Cheap filter before decoding: the VM's id appears in the line.
		if !strings.Contains(string(line), meta.ID) && !strings.Contains(string(line), `"vm_create"`) {
			continue
		}
		var e auditEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		var args map[string]any
		_ = json.Unmarshal(e.Args, &args)
		mine := false
		for _, k := range []string{"vm_id", "debugger_vm_id", "source_vm_id", "target_vm_id"} {
			mine = mine || args[k] == meta.ID
		}
		// The vm_create that made this VM: just before its creation,
		// with its name (vm_create's arguments do not hold the id).
		if e.Tool == "vm_create" && !mine {
			d := meta.CreatedAt.Sub(e.Time)
			name, _ := args["name"].(string)
			mine = d >= -2*time.Second && d <= 10*time.Minute && name == meta.Name && e.Time.Add(time.Duration(e.DurationMS)*time.Millisecond).After(meta.CreatedAt.Add(-2*time.Second))
		}
		if !mine || e.Time.Before(meta.CreatedAt.Add(-10*time.Minute)) {
			continue
		}
		it := Item{Time: e.Time, Kind: "call", Name: e.Tool, Summary: summarizeArgs(args), Error: e.Error, DurationMS: e.DurationMS, Session: e.Session}
		t.Items = append(t.Items, it)
		t.Calls++
		t.Tools[e.Tool]++
		if !e.OK || e.Error != "" {
			t.Errors++
		}
		if e.Session != "" {
			sessions[e.Session] = true
		}
	}
}

// summarizeArgs renders a call's arguments on one line, without the VM id
// and with long values cut.
func summarizeArgs(args map[string]any) string {
	keys := make([]string, 0, len(args))
	for k := range args {
		if k != "vm_id" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		var v string
		switch x := args[k].(type) {
		case string:
			v = x
		default:
			b, _ := json.Marshal(x)
			v = string(b)
		}
		v = strings.Join(strings.Fields(v), " ")
		if len(v) > 160 {
			v = v[:157] + "..."
		}
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, " ")
}

func (t *Timeline) title() string {
	n := t.VM.ID
	if t.VM.Name != "" {
		n = t.VM.Name + " (" + t.VM.ID + ")"
	}
	return "qfa session timeline: VM " + n
}

func (t *Timeline) facts() [][2]string {
	f := [][2]string{
		{"Image", t.VM.Image}, {"Created", t.VM.CreatedAt.Format(time.RFC3339)},
		{"Tool calls", fmt.Sprintf("%d (%d failed)", t.Calls, t.Errors)}, {"Crashes", fmt.Sprint(t.Crashes)},
	}
	if t.VM.Profile != "" {
		f = append(f, [2]string{"Profile", t.VM.Profile})
	}
	if t.VM.Kernel != "" {
		f = append(f, [2]string{"Kernel build", t.VM.Kernel})
	}
	if t.VM.QemuBuild != "" {
		f = append(f, [2]string{"QEMU build", t.VM.QemuBuild})
	}
	if t.VM.ForkOf != "" {
		f = append(f, [2]string{"Fork of", t.VM.ForkOf})
	}
	if len(t.Sessions) > 0 {
		f = append(f, [2]string{"Agent sessions", strings.Join(t.Sessions, ", ")})
	}
	f = append(f, [2]string{"Generated", t.Generated.Format(time.RFC3339)})
	return f
}

// Markdown writes the timeline as Markdown.
func (t *Timeline) Markdown(w io.Writer) {
	fmt.Fprintf(w, "# %s\n\n", t.title())
	for _, f := range t.facts() {
		fmt.Fprintf(w, "- **%s:** %s\n", f[0], mdEscape(f[1]))
	}
	fmt.Fprintf(w, "\n| Time (UTC) | | What | Details |\n|---|---|---|---|\n")
	for _, it := range t.Items {
		mark := "call"
		switch {
		case it.Kind == "event" && it.Class == events.ClassCrash:
			mark = "**CRASH**"
		case it.Kind == "event":
			mark = "event"
		case it.Error != "":
			mark = "call (failed)"
		}
		what := "`" + it.Name + "`"
		if it.DurationMS > 0 {
			what += fmt.Sprintf(" (%s)", (time.Duration(it.DurationMS) * time.Millisecond).Round(time.Millisecond))
		}
		det := it.Summary
		if it.Error != "" {
			det += " → error: " + it.Error
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s |\n", it.Time.Format("15:04:05.000"), mark, mdEscape(what), mdEscape(cut(det, 400)))
	}
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "\r", "").Replace(s)
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n-3] + "..."
	}
	return s
}

// HTML writes the timeline as a self-contained page (no scripts or
// external resources; light and dark themes).
func (t *Timeline) HTML(w io.Writer) {
	e := html.EscapeString
	fmt.Fprintf(w, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark"><title>%s</title>
<style>
:root{color-scheme:light dark;--fg:light-dark(#1f2328,#e6edf3);--bg:light-dark(#fff,#0d1117);--mute:light-dark(#59636e,#9198a1);--line:light-dark(#d1d9e0,#3d444d);--crash:light-dark(#cf222e,#ff7b72);--err:light-dark(#9a6700,#d29922);--ev:light-dark(#0969da,#4493f8)}
body{font:14px/1.45 system-ui,sans-serif;color:var(--fg);background:var(--bg);margin:2rem auto;max-width:72rem;padding:0 1rem}
h1{font-size:1.4rem}dl{display:grid;grid-template-columns:max-content 1fr;gap:.2rem 1rem}dt{color:var(--mute)}dd{margin:0}
table{border-collapse:collapse;width:100%%;margin-top:1.5rem}th,td{border-bottom:1px solid var(--line);padding:.35rem .5rem;text-align:left;vertical-align:top}
th{position:sticky;top:0;background:var(--bg)}td.t{white-space:nowrap;font-variant-numeric:tabular-nums;color:var(--mute)}
code{font:12.5px ui-monospace,monospace}td.d{overflow-wrap:anywhere}
.visually-hidden{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%%);white-space:nowrap}
tr.crash td{color:var(--crash);font-weight:600}tr.failed .k{color:var(--err)}tr.event .k{color:var(--ev)}
</style></head><body>
<h1>%s</h1><dl>`, e(t.title()), e(t.title()))
	for _, f := range t.facts() {
		fmt.Fprintf(w, "<dt>%s</dt><dd>%s</dd>", e(f[0]), e(f[1]))
	}
	fmt.Fprint(w, `</dl>
<table><caption class="visually-hidden">Tool calls and VM events in time order</caption>
<thead><tr><th scope="col">Time (UTC)</th><th scope="col">Kind</th><th scope="col">What</th><th scope="col">Details</th></tr></thead><tbody>`)
	for _, it := range t.Items {
		cls, kind := "call", "call"
		switch {
		case it.Kind == "event" && it.Class == events.ClassCrash:
			cls, kind = "crash", "crash"
		case it.Kind == "event":
			cls, kind = "event", it.Class
		case it.Error != "":
			cls, kind = "failed", "call failed"
		}
		what := "<code>" + e(it.Name) + "</code>"
		if it.DurationMS > 0 {
			what += fmt.Sprintf(" <small>%s</small>", (time.Duration(it.DurationMS) * time.Millisecond).Round(time.Millisecond))
		}
		det := e(cut(it.Summary, 600))
		if it.Error != "" {
			det += "<br><strong>error:</strong> " + e(cut(it.Error, 600))
		}
		fmt.Fprintf(w, `<tr class="%s"><td class="t">%s</td><td class="k">%s</td><td>%s</td><td class="d">%s</td></tr>`,
			cls, it.Time.Format("15:04:05.000"), e(kind), what, det)
	}
	fmt.Fprint(w, "</tbody></table></body></html>\n")
}
