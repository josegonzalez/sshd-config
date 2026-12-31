package lsp

import (
	"context"
	"sort"
	"time"

	"sshd-config/internal/lint"
)

// akey identifies an analysis: "f:" plus the canonical path of a file root,
// or "u:" plus the URI of a non-file document.
type akey string

func fileKey(canon string) akey { return akey("f:" + canon) }
func uriKey(u string) akey      { return akey("u:" + u) }

// analysis is one entry point or standalone document and its last accepted
// run.
type analysis struct {
	key   akey
	entry bool

	// The fields below describe the last accepted run.
	result *lint.Analysis
	// rootPath is the path the run was given; rootCanon its canonical key.
	rootPath  string
	rootCanon string
	rootURI   string
	scopeDir  string
	// snap holds the buffer each open file was read from, by canonical
	// path (the root included).
	snap map[string]*buffer
	// files maps the canonical path of every parsed file to the path lint
	// used for it.
	files map[string]string
	// index converts spans in each parsed file, by the path lint used.
	index map[string]*lineIndex
	// findings holds the run's findings by canonical path.
	findings map[string][]lint.Finding
}

func (a *analysis) reaches(canon string) bool {
	if a.files == nil {
		return false
	}
	_, ok := a.files[canon]
	return ok
}

// canonOf maps a path lint reported to the canonical key used here.
func (a *analysis) canonOf(path string) string {
	if path == a.rootPath {
		return a.rootCanon
	}
	if c, ok := a.result.Canonical[path]; ok {
		return c
	}
	return path
}

// currentFor reports whether the run read d's current buffer.
func (a *analysis) currentFor(d *document) bool {
	return a.snap != nil && a.snap[d.canon] == d.buf
}

// markDirty marks keys for a run and cancels the current run if it is for
// one of them.
func (s *Server) markDirty(keys ...akey) {
	if len(keys) == 0 {
		return
	}
	s.counter++
	s.lastTrigger = time.Now()
	for _, k := range keys {
		if _, ok := s.analyses[k]; !ok {
			continue
		}
		if _, ok := s.dirty[k]; !ok {
			s.dirty[k] = s.counter
		}
		if s.runActive && s.running == k && s.runCancel != nil {
			s.runCancel()
		}
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// signalChanged wakes pull requests waiting for runs to finish.
func (s *Server) signalChanged() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// reconcile makes the set of analyses match the open documents: one per
// entry point (an open sshd_config), and one per other open document that no
// entry point's last accepted run reaches.
func (s *Server) reconcile() {
	want := map[akey]bool{}
	reached := map[string]bool{}
	for canon, list := range s.byCanon {
		if list[0].isEntryName() {
			want[fileKey(canon)] = true
			if a := s.analyses[fileKey(canon)]; a != nil && a.entry {
				for c := range a.files {
					reached[c] = true
				}
			}
		}
	}
	for canon, list := range s.byCanon {
		if !list[0].isEntryName() && !reached[canon] {
			want[fileKey(canon)] = false
		}
	}
	for u, d := range s.docs {
		if !d.isFile {
			want[uriKey(u)] = false
		}
	}

	changed := false
	for k, a := range s.analyses {
		entry, ok := want[k]
		if !ok {
			delete(s.analyses, k)
			delete(s.dirty, k)
			if s.runActive && s.running == k && s.runCancel != nil {
				s.runCancel()
			}
			for _, d := range s.docs {
				delete(d.pending, k)
			}
			changed = true
			if a.result != nil {
				s.refresh = true
			}
			continue
		}
		if a.entry != entry {
			a.entry = entry
			s.markDirty(k)
		}
	}
	var added []akey
	for k, entry := range want {
		if _, ok := s.analyses[k]; !ok {
			s.analyses[k] = &analysis{key: k, entry: entry}
			added = append(added, k)
		}
	}
	s.markDirty(added...)
	if changed {
		s.signalChanged()
	}
}

// job is a snapshot taken for one run.
type job struct {
	key       akey
	gen       uint64
	rootPath  string
	rootCanon string
	rootURI   string
	rootBuf   *buffer
	scopeDir  string
	entry     bool
	snap      map[string]*buffer
	opts      lint.Options
	ctx       context.Context
}

func (s *Server) snapshot(k akey) *job {
	a := s.analyses[k]
	if a == nil {
		return nil
	}
	var root *document
	for _, d := range s.docs {
		if d.key() == k && s.isPrimary(d) {
			root = d
			break
		}
	}
	if root == nil {
		return nil
	}
	j := &job{
		key: k, gen: s.gen, rootCanon: root.canon, rootURI: root.uri, rootBuf: root.buf,
		entry: a.entry, snap: map[string]*buffer{root.canon: root.buf},
	}
	j.opts = lint.Options{Distro: s.cfg.distro, Root: s.cfg.root, MaxFileBytes: maxFileBytes, Overlay: map[string][]byte{}}
	for canon, list := range s.byCanon {
		j.opts.Overlay[canon] = list[0].buf.data
		j.snap[canon] = list[0].buf
	}
	if root.isFile {
		j.rootPath = root.path
		if a.entry {
			j.scopeDir = root.scopeDir
		}
	} else {
		j.rootPath = root.uri
		switch {
		case s.cfg.baseDir != "":
			j.opts.BaseDir = s.cfg.baseDir
		case len(s.cfg.folderPaths) > 0:
			j.opts.BaseDir = s.cfg.folderPaths[0]
		default:
			j.opts.NoRelativeIncludes = true
		}
	}
	return j
}

// worker runs every analysis, one at a time.
func (s *Server) worker() {
	defer s.crashOnPanic()
	for {
		s.mu.Lock()
		for len(s.dirty) == 0 || s.shutdown {
			s.mu.Unlock()
			select {
			case <-s.wake:
			case <-s.quit:
				return
			}
			s.mu.Lock()
		}
		wait := time.Until(s.lastTrigger.Add(s.debounce))
		if wait > 0 {
			s.mu.Unlock()
			select {
			case <-time.After(wait):
			case <-s.quit:
				return
			}
			continue
		}
		j := s.takeJob()
		s.mu.Unlock()
		if j == nil {
			continue
		}
		s.run(j)
	}
}

// takeJob takes the dirty key with the lowest mark and snapshots it.
func (s *Server) takeJob() *job {
	keys := make([]akey, 0, len(s.dirty))
	for k := range s.dirty {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if s.dirty[keys[i]] != s.dirty[keys[j]] {
			return s.dirty[keys[i]] < s.dirty[keys[j]]
		}
		return keys[i] < keys[j]
	})
	k := keys[0]
	delete(s.dirty, k)
	j := s.snapshot(k)
	if j == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.running, s.runActive, s.runCancel = k, true, cancel
	j.ctx = ctx
	return j
}

func (s *Server) run(j *job) {
	if s.beforeAnalyze != nil {
		s.beforeAnalyze(string(j.key))
	}
	res, err := lint.Analyze(j.ctx, j.rootPath, j.rootBuf.data, j.opts)
	s.finish(j, res, err)
	s.flushRefresh()
}

func (s *Server) finish(j *job, res *lint.Analysis, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runActive = false
	if s.runCancel != nil {
		s.runCancel()
		s.runCancel = nil
	}
	a := s.analyses[j.key]
	if a == nil {
		return
	}
	if err != nil || !s.acceptable(j, res) {
		s.redirty(j.key)
		return
	}
	a.result = res
	a.rootPath, a.rootCanon, a.rootURI, a.scopeDir = j.rootPath, j.rootCanon, j.rootURI, j.scopeDir
	a.snap = j.snap
	a.files = map[string]string{}
	a.index = map[string]*lineIndex{}
	for p, f := range res.Files {
		c := a.canonOf(p)
		if prev, ok := a.files[c]; !ok || p < prev {
			a.files[c] = p
		}
		a.index[p] = newLineIndex(f.Src, s.utf8)
	}
	a.findings = map[string][]lint.Finding{}
	for _, f := range res.Findings {
		c := a.canonOf(f.File)
		a.findings[c] = append(a.findings[c], f)
	}
	for _, d := range s.docs {
		if d.pending[j.key] && a.currentFor(d) {
			delete(d.pending, j.key)
		}
	}
	s.refresh = true
	s.reconcile()
	s.recomputePublish()
	s.signalChanged()
}

// redirty marks a key again after a cancelled or discarded run.
func (s *Server) redirty(k akey) {
	if _, ok := s.analyses[k]; !ok {
		return
	}
	s.counter++
	if _, ok := s.dirty[k]; !ok {
		s.dirty[k] = s.counter
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// acceptable reports whether a run still describes what the server serves:
// same settings, and every file it read is served the same way.
func (s *Server) acceptable(j *job, res *lint.Analysis) bool {
	if s.gen != j.gen {
		return false
	}
	var root *document
	for _, d := range s.docs {
		if d.key() == j.key && s.isPrimary(d) {
			root = d
		}
	}
	if root == nil || root.buf != j.rootBuf || root.uri != j.rootURI {
		return false
	}
	for p := range res.Files {
		if p == j.rootPath {
			continue
		}
		c := res.Canonical[p]
		cur := s.primary(c)
		if b, ok := j.snap[c]; ok {
			if cur == nil || cur.buf != b {
				return false
			}
		} else if cur != nil {
			return false
		}
	}
	return true
}
