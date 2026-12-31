package lsp

import (
	"context"

	"go.lsp.dev/jsonrpc2"
	"go.lsp.dev/protocol"
)

// dispatchFeature handles the language feature requests.
func (s *Server) dispatchFeature(ctx context.Context, req *jsonrpc2.Request) (any, bool, error) {
	return nil, false, nil
}

// featureCapabilities advertises the language features.
func (s *Server) featureCapabilities(caps *protocol.ServerCapabilities) {}

// featureRefresh asks the client to refresh features that depend on
// analyses.
func (s *Server) featureRefresh() {}
