package lsp

import (
	"path/filepath"
	"slices"

	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"

	"sshd-config/internal/lint"
)

// buffer is one version of a document's text. Buffers are never changed
// after they are made, so a snapshot can hold one safely.
type buffer struct {
	data    []byte
	version int32
}

// document is an open document.
type document struct {
	uri    string
	isFile bool
	// path is the file path for file documents.
	path string
	// canon is the canonical path for file documents; non-file documents
	// use their analysis key.
	canon string
	// scopeDir is the canonical directory of a file named sshd_config.
	scopeDir string
	buf      *buffer
	seq      uint64
	// pending are keys whose runs must catch up with this document's
	// current buffer before it is pushed again (push clients only).
	pending map[akey]bool
}

func (d *document) isEntryName() bool {
	return d.isFile && filepath.Base(d.path) == "sshd_config"
}

func (d *document) key() akey {
	if d.isFile {
		return fileKey(d.canon)
	}
	return uriKey(d.uri)
}

// docPaths computes, off the server lock, a document's path, canonical path
// and scope directory.
func docPaths(u string) (isFile bool, path, canon, scopeDir string) {
	parsed := uri.URI(u)
	if !parsed.IsFile() {
		return false, "", string(uriKey(u)), ""
	}
	path = parsed.FsPath()
	canon = lint.CanonicalPath(path)
	if filepath.Base(path) == "sshd_config" {
		scopeDir = lint.CanonicalPath(filepath.Dir(path))
	}
	return true, path, canon, scopeDir
}

// primary returns the primary document for a canonical path, or nil.
func (s *Server) primary(canon string) *document {
	if list := s.byCanon[canon]; len(list) > 0 {
		return list[0]
	}
	return nil
}

func (s *Server) isPrimary(d *document) bool {
	if !d.isFile {
		return true
	}
	return s.primary(d.canon) == d
}

// reaching lists the analyses whose last accepted run read canon.
func (s *Server) reaching(canon string) []akey {
	var keys []akey
	for k, a := range s.analyses {
		if a.reaches(canon) {
			keys = append(keys, k)
		}
	}
	return keys
}

// trigger marks a document's own analysis and every analysis reaching it,
// and returns the ones that exist.
func (s *Server) trigger(d *document) []akey {
	keys := s.reaching(d.canon)
	if _, ok := s.analyses[d.key()]; ok && !slices.Contains(keys, d.key()) {
		keys = append(keys, d.key())
	}
	s.markDirty(keys...)
	return keys
}

func (s *Server) didOpen(p *protocol.DidOpenTextDocumentParams) {
	u := string(p.TextDocument.URI)
	isFile, path, canon, scopeDir := docPaths(u)

	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.docs[u]; old != nil {
		s.closeLocked(old)
	}
	s.seq++
	d := &document{
		uri: u, isFile: isFile, path: path, canon: canon, scopeDir: scopeDir,
		buf: &buffer{data: []byte(p.TextDocument.Text), version: p.TextDocument.Version},
		seq: s.seq,
	}
	s.openLocked(d)
	if s.pullSupported() {
		s.send.push(u, nil, nil)
		s.published[u] = fingerprint(nil)
	}
	s.recomputePublish()
}

// openLocked adds a document and, when it becomes the primary for its file,
// triggers its analyses.
func (s *Server) openLocked(d *document) {
	s.docs[d.uri] = d
	if d.isFile {
		s.byCanon[d.canon] = append(s.byCanon[d.canon], d)
	}
	if !s.isPrimary(d) {
		return
	}
	reached := len(s.reaching(d.canon)) > 0
	s.reconcile()
	keys := s.trigger(d)
	if reached && !s.pullSupported() {
		s.addPending(d, keys)
	}
}

func (s *Server) addPending(d *document, keys []akey) {
	if d.pending == nil {
		d.pending = map[akey]bool{}
	}
	for _, k := range keys {
		d.pending[k] = true
	}
}

func (s *Server) didChange(p *protocol.DidChangeTextDocumentParams) {
	u := string(p.TextDocument.URI)
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.docs[u]
	if d == nil {
		return
	}
	data := d.buf.data
	for _, c := range p.ContentChanges {
		switch c := c.(type) {
		case *protocol.TextDocumentContentChangePartial:
			idx := newLineIndex(data, s.utf8)
			start, end := idx.offsets(c.Range)
			next := make([]byte, 0, len(data)-(end-start)+len(c.Text))
			next = append(next, data[:start]...)
			next = append(next, c.Text...)
			next = append(next, data[end:]...)
			data = next
		case *protocol.TextDocumentContentChangeWholeDocument:
			data = []byte(c.Text)
		}
	}
	d.buf = &buffer{data: data, version: p.TextDocument.Version}
	if !s.isPrimary(d) {
		return
	}
	keys := s.trigger(d)
	if !s.pullSupported() {
		s.addPending(d, keys)
	}
	s.recomputePublish()
}

func (s *Server) didSave(p *protocol.DidSaveTextDocumentParams) {
	u := string(p.TextDocument.URI)
	isFile, path, canon, scopeDir := docPaths(u)

	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.docs[u]
	if d == nil {
		return
	}
	if isFile && canon != d.canon {
		// The file now resolves elsewhere (for example it was created under
		// a symlinked directory): close the old key and open the new one.
		buf := d.buf
		s.closeLocked(d)
		s.seq++
		nd := &document{uri: u, isFile: isFile, path: path, canon: canon, scopeDir: scopeDir, buf: buf, seq: s.seq}
		s.openLocked(nd)
		s.recomputePublish()
		return
	}
	if !s.isPrimary(d) {
		return
	}
	s.trigger(d)
	s.recomputePublish()
}

func (s *Server) didClose(p *protocol.DidCloseTextDocumentParams) {
	u := string(p.TextDocument.URI)
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.docs[u]
	if d == nil {
		return
	}
	s.closeLocked(d)
	s.recomputePublish()
}

// closeLocked removes a document. Closing the primary hands over to the
// next-earliest URI for the same file, or, for the last one, removes its own
// analysis and re-runs the analyses that reach it from disk.
func (s *Server) closeLocked(d *document) {
	delete(s.docs, d.uri)
	wasPrimary := s.isPrimary(d)
	if d.isFile {
		list := slices.DeleteFunc(slices.Clone(s.byCanon[d.canon]), func(x *document) bool { return x == d })
		if len(list) == 0 {
			delete(s.byCanon, d.canon)
		} else {
			s.byCanon[d.canon] = list
		}
	}
	if !wasPrimary {
		delete(s.published, d.uri)
		return
	}
	s.markDirty(s.reaching(d.canon)...)
	if next := s.primary(d.canon); next != nil && d.isFile {
		s.markDirty(next.key())
	}
	s.reconcile()
}
