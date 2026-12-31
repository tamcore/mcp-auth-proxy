// Package ui renders every HTML page of the proxy from embedded templates and
// serves the same-origin stylesheet and script under /static/.
package ui

//go:generate tailwindcss -i src/input.css -o assets/app.css --minify

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

//go:embed assets/app.css assets/*.js assets/manifest.json assets/*.png templates/*.tmpl
var files embed.FS

// User is the logged-in user shown in the navigation.
type User struct {
	Name  string
	Admin bool
}

// Page is the data every template receives. Data is page specific.
type Page struct {
	Title string
	User  *User
	Data  any
	// Section is the rendered page name; Render sets it for the nav.
	Section string
}

type asset struct {
	body  []byte
	ctype string
}

// Renderer holds the parsed page templates and the static assets.
type Renderer struct {
	pages  map[string]*template.Template
	assets map[string]asset
	logger *slog.Logger
}

// New parses the embedded templates. It panics on a broken template, which is
// a build defect, not a runtime condition.
func New(logger *slog.Logger) *Renderer {
	if logger == nil {
		logger = slog.Default()
	}
	r := &Renderer{pages: map[string]*template.Template{}, assets: map[string]asset{}, logger: logger}
	versions := map[string]string{}
	names := []string{"app.css", "app.js", "pending.js", "push.js", "sw.js", "whitelist.js", "manifest.json",
		"icon-180.png", "icon-192.png", "icon-512.png"}
	for _, name := range names {
		body, err := files.ReadFile("assets/" + name)
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(body)
		versions[name] = hex.EncodeToString(sum[:4])
		r.assets[name] = asset{body: body, ctype: mime.TypeByExtension(path.Ext(name))}
	}
	layout := template.Must(template.New("layout").Funcs(templateFuncs(versions)).ParseFS(files,
		"templates/layout.tmpl", "templates/conditions.tmpl", "templates/schedules.tmpl"))
	pages, err := fs.Glob(files, "templates/*.tmpl")
	if err != nil {
		panic(err)
	}
	for _, p := range pages {
		name := strings.TrimSuffix(path.Base(p), ".tmpl")
		if name == "layout" || name == "conditions" || name == "schedules" { // parts of other pages
			continue
		}
		r.pages[name] = template.Must(template.Must(layout.Clone()).ParseFS(files, p))
	}
	return r
}

func templateFuncs(versions map[string]string) template.FuncMap {
	return template.FuncMap{
		"asset":      func(name string) string { return "/static/" + name + "?v=" + versions[name] },
		"shellQuote": func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" },
		"themes":     func() []string { return []string{"auto", "light", "dark"} },
		"list":       func(v ...any) []any { return v },
		"ptr":        func(t time.Time) *time.Time { return &t },
		"initial": func(name string) string {
			if name == "" {
				return "?"
			}
			return string([]rune(name)[:1])
		},
		"navItems":   navItems,
		"usedBy":     usedByNote,
		"deleteNote": deleteNote,
		"toolCallsLabel": func(retention string) string {
			if retention == "" {
				return "Tool calls"
			}
			return "Recorded tool calls (last " + retention + ")"
		},
		"toolCalls": func(retention string, n int) string {
			if retention == "" {
				return "audit off"
			}
			return strconv.Itoa(n)
		},
		"when": func(t *time.Time) template.HTML {
			if t == nil {
				return "never"
			}
			return timeTag(*t, "2006-01-02 15:04 UTC", "")
		},
		"stamp": func(t time.Time) template.HTML { return timeTag(t, "2006-01-02 15:04:05 UTC", " data-seconds") },
	}
}

// timeTag renders t in UTC as the fallback text; app.js rewrites it to the browser's zone.
func timeTag(t time.Time, layout, attrs string) template.HTML {
	u := t.UTC()
	//nolint:gosec // only formatted timestamps and constant attributes, no user input
	return template.HTML(`<time datetime="` + u.Format(time.RFC3339) + `"` + attrs + `>` + u.Format(layout) + `</time>`)
}

// Render writes page name with the given HTTP status.
func (r *Renderer) Render(w http.ResponseWriter, status int, name string, p Page) {
	t, ok := r.pages[name]
	if !ok {
		r.fail(w, fmt.Errorf("unknown page %q", name))
		return
	}
	p.Section = name
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", p); err != nil {
		r.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store") // pages have tokens, codes and history
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (r *Renderer) fail(w http.ResponseWriter, err error) {
	r.logger.Error("render page", "error", err)
	http.Error(w, "could not render page", http.StatusInternalServerError)
}

// Static serves /static/{name}. URLs carry a content hash, so responses are
// cacheable forever.
func (r *Renderer) Static() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		a, ok := r.assets[strings.TrimPrefix(req.URL.Path, "/static/")]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", a.ctype)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, req, "", time.Time{}, bytes.NewReader(a.body))
	})
}

// ServiceWorker serves sw.js from the site root, so its scope covers every
// page. It is revalidated on each load so updates reach browsers.
func (r *Renderer) ServiceWorker() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		a := r.assets["sw.js"]
		w.Header().Set("Content-Type", a.ctype)
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, req, "", time.Time{}, bytes.NewReader(a.body))
	})
}

// TouchIcon serves the app icon at the fixed root paths iOS probes when it
// adds a site to the Home Screen; it ignores <link rel="apple-touch-icon">.
func (r *Renderer) TouchIcon() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		a := r.assets["icon-180.png"]
		sum := sha256.Sum256(a.body)
		w.Header().Set("Content-Type", a.ctype)
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, req, "", time.Time{}, bytes.NewReader(a.body))
	})
}

// navItem is one navigation link; Section is the page name that marks it current.
type navItem struct {
	Href, Label, Section string
}

func navItems(admin bool) []navItem {
	items := []navItem{
		{"/", "Portal", "portal"},
		{"/portal/whitelist", "Whitelist", "whitelist"},
		{"/portal/audit", "Audit log", "audit"},
		{"/settings", "Settings", "settings"},
	}
	if admin {
		items = append(items, navItem{"/admin", "Admin", "admin"})
	}
	return items
}

func usedByNote(keys string) string {
	if keys == "" {
		return "No key uses it."
	}
	return "Keys that use it: " + keys + "."
}

// deleteNote says what deleting an own server changes.
func deleteNote(s Server) string {
	const gone = "Its address and token are deleted. You cannot undo this. "
	switch {
	case s.Unusable:
		return gone + "The proxy does not use this server, so nothing changes for your keys."
	case s.Replaces != "" && s.UsedBy != "":
		return gone + usedByNote(s.UsedBy) + " They then use the " + s.Replaces + " server of the same name."
	}
	return gone + usedByNote(s.UsedBy)
}
