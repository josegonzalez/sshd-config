package lsp

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/go-json-experiment/json/jsontext"
	"go.lsp.dev/protocol"

	"sshd-config/internal/lint"
)

const settingsSection = "sshd-config"

// config is the resolved settings.
type config struct {
	distro *lint.Distro
	// root is the effective Root for analyses.
	root string
	// baseDir resolves relative includes in non-file documents; "" means
	// the first workspace folder, if any.
	baseDir     string
	matchIndent string
	// folderPaths are the workspace folders as the client gave them.
	folderPaths []string
}

type itemKind int

const (
	itemStart itemKind = iota
	itemInitialized
	itemConfig
	itemFolders
)

type settingsItem struct {
	kind    itemKind
	raw     jsontext.Value
	folders []string
	added   []string
	removed []string
}

// settingsQueue is an unbounded FIFO, so the read loop never blocks on it.
type settingsQueue struct {
	mu     sync.Mutex
	items  []settingsItem
	signal chan struct{}
}

func newSettingsQueue() *settingsQueue {
	return &settingsQueue{signal: make(chan struct{}, 1)}
}

func (q *settingsQueue) push(it settingsItem) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, it)
	select {
	case q.signal <- struct{}{}:
	default:
	}
}

func (q *settingsQueue) pop() (settingsItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return settingsItem{}, false
	}
	it := q.items[0]
	q.items = q.items[1:]
	return it, true
}

// settingValue is one validated setting. unknownDistro marks a distro value
// that isn't a known ID, which falls through to detection.
type settingValue struct {
	str           string
	unknownDistro bool
}

type settingsState struct {
	init    map[string]settingValue
	client  map[string]settingValue
	folders []string
}

func (s *Server) resolveDefaults() config {
	d := s.flagDistro
	if d == nil {
		d = s.detected
	}
	return config{distro: d, root: s.flagRoot}
}

// settingsLoop handles settings items one at a time, in arrival order. It
// alone owns the raw settings and folder list, and alone sends showMessage.
func (s *Server) settingsLoop() {
	defer s.crashOnPanic()
	st := &settingsState{}
	for {
		select {
		case <-s.settings.signal:
		case <-s.quit:
			return
		}
		for {
			it, ok := s.settings.pop()
			if !ok {
				break
			}
			if s.stopped.Load() {
				return
			}
			s.handleSettings(st, it)
		}
	}
}

func (s *Server) handleSettings(st *settingsState, it settingsItem) {
	var msgs []string
	changed := false
	switch it.kind {
	case itemStart:
		obj, _ := asObject(it.raw)
		st.init, msgs = validateSettings(obj)
		st.folders = it.folders
		changed = true
	case itemInitialized:
		if obj, ok := s.pullConfiguration(); ok {
			st.client, msgs = validateSettings(obj)
			changed = true
		}
	case itemConfig:
		obj, kind := settingsObject(it.raw)
		switch kind {
		case settingsNull:
			if o, ok := s.pullConfiguration(); ok {
				st.client, msgs = validateSettings(o)
				changed = true
			}
		case settingsObj:
			st.client, msgs = validateSettings(obj)
			changed = true
		}
	case itemFolders:
		for _, r := range it.removed {
			st.folders = slices.DeleteFunc(st.folders, func(f string) bool { return f == r })
		}
		for _, a := range it.added {
			if !slices.Contains(st.folders, a) {
				st.folders = append(st.folders, a)
			}
		}
		changed = true
	}
	if !changed {
		return
	}
	cfg, more := s.resolve(st)
	msgs = append(msgs, more...)
	canon := make([]string, len(st.folders))
	for i, f := range st.folders {
		canon[i] = lint.CanonicalPath(f)
	}
	s.applySettings(cfg, canon)
	s.flushRefresh()
	for _, m := range msgs {
		s.showMessage(m)
	}
}

type settingsKind int

const (
	settingsNone settingsKind = iota
	settingsNull
	settingsObj
)

// settingsObject reads didChangeConfiguration's settings: null asks for a
// pull, an object with an "sshd-config" member uses that member when it is
// an object, any other object is read as the flat settings object, and
// anything else is no change.
func settingsObject(raw jsontext.Value) (map[string]jsontext.Value, settingsKind) {
	if len(raw) == 0 || raw.Kind() == 'n' {
		return nil, settingsNull
	}
	obj, ok := asObject(raw)
	if !ok {
		return nil, settingsNone
	}
	if member, ok := obj[settingsSection]; ok {
		inner, ok := asObject(member)
		if !ok {
			return nil, settingsNone
		}
		return inner, settingsObj
	}
	return obj, settingsObj
}

func asObject(raw jsontext.Value) (map[string]jsontext.Value, bool) {
	if len(raw) == 0 || raw.Kind() != '{' {
		return map[string]jsontext.Value{}, false
	}
	var obj map[string]jsontext.Value
	if err := protocol.Unmarshal(raw, &obj); err != nil {
		return map[string]jsontext.Value{}, false
	}
	return obj, true
}

// pullConfiguration asks the client for the settings section and waits for
// the reply. A null, non-object, failed or late reply is no change.
func (s *Server) pullConfiguration() (map[string]jsontext.Value, bool) {
	s.mu.Lock()
	supported := s.configurationSupported()
	s.mu.Unlock()
	if !supported || s.stopped.Load() || s.down.Load() {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.requestTimeout)
	defer cancel()
	section := settingsSection
	items, err := s.client.Configuration(ctx, &protocol.ConfigurationParams{Items: []protocol.ConfigurationItem{{Section: &section}}})
	if err != nil {
		if !s.stopped.Load() {
			s.log.Printf("workspace/configuration: %v", err)
		}
		return nil, false
	}
	if len(items) == 0 {
		return nil, false
	}
	return asObject(items[0])
}

// validateSettings keeps the valid keys of a settings object. A null value
// counts as absent; an invalid one is reported and counts as absent, except
// distro, where an unknown value falls through to detection.
func validateSettings(obj map[string]jsontext.Value) (map[string]settingValue, []string) {
	out := map[string]settingValue{}
	var msgs []string
	str := func(key string) (string, bool, bool) {
		raw, ok := obj[key]
		if !ok || raw.Kind() == 'n' {
			return "", false, true
		}
		if raw.Kind() != '"' {
			return "", true, false
		}
		var v string
		if err := protocol.Unmarshal(raw, &v); err != nil {
			return "", true, false
		}
		return v, true, true
	}
	if v, present, ok := str("distro"); present {
		if _, err := lint.LookupDistro(v); ok && err == nil {
			out["distro"] = settingValue{str: v}
		} else {
			out["distro"] = settingValue{unknownDistro: true}
			msgs = append(msgs, fmt.Sprintf("sshd-config: unknown distro setting; expected one of %s. Detecting the release instead.", strings.Join(lint.DistroIDs(), ", ")))
		}
	}
	for _, key := range []string{"root", "baseDir"} {
		v, present, ok := str(key)
		if !present {
			continue
		}
		if !ok {
			msgs = append(msgs, fmt.Sprintf("sshd-config: the %s setting must be a string; ignoring it.", key))
			continue
		}
		out[key] = settingValue{str: v}
	}
	if v, present, ok := str("matchIndent"); present {
		if ok && validIndent(v) {
			out["matchIndent"] = settingValue{str: v}
		} else {
			msgs = append(msgs, "sshd-config: the matchIndent setting must be 1 to 16 spaces or tabs; ignoring it.")
		}
	}
	return out, msgs
}

func validIndent(v string) bool {
	return len(v) >= 1 && len(v) <= 16 && strings.Trim(v, " \t") == ""
}

// resolve layers the client settings over initializationOptions, key by key.
func (s *Server) resolve(st *settingsState) (config, []string) {
	var msgs []string
	get := func(key string) (settingValue, bool) {
		if v, ok := st.client[key]; ok {
			return v, true
		}
		v, ok := st.init[key]
		return v, ok
	}
	cfg := config{folderPaths: append([]string(nil), st.folders...)}

	cfg.distro = s.flagDistro
	if cfg.distro == nil {
		if v, ok := get("distro"); ok && !v.unknownDistro {
			cfg.distro, _ = lint.LookupDistro(v.str)
		}
	}
	if cfg.distro == nil {
		cfg.distro = s.detected
	}

	resolvePath := func(key string) string {
		v, ok := get(key)
		if !ok {
			return ""
		}
		p := v.str
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		if len(st.folders) == 0 {
			msgs = append(msgs, fmt.Sprintf("sshd-config: the %s setting %q is relative and there is no workspace folder to resolve it against; ignoring it.", key, p))
			return ""
		}
		return filepath.Join(st.folders[0], p)
	}
	cfg.root = s.flagRoot
	if cfg.root == "" {
		cfg.root = resolvePath("root")
	}
	cfg.baseDir = resolvePath("baseDir")
	if v, ok := get("matchIndent"); ok {
		cfg.matchIndent = v.str
	}
	return cfg, msgs
}

// applySettings stores new settings and folders, and re-runs every analysis.
func (s *Server) applySettings(cfg config, canonFolders []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = cfg
	s.folders = canonFolders
	s.gen++
	keys := make([]akey, 0, len(s.analyses))
	for k := range s.analyses {
		keys = append(keys, k)
	}
	s.markDirty(keys...)
	s.reconcile()
	s.recomputePublish()
}
