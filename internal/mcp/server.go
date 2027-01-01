package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/I-invincib1e/httli/internal/domain"
)

const (
	// DefaultProtocolVersion is the MCP protocol version advertised by default.
	DefaultProtocolVersion = "2024-11-05"

	defaultServerName    = "httli-mcp"
	defaultServerVersion = "0.1.0"

	maxRPCMessageBytes = 4 * 1024 * 1024 // 4 MiB max JSON-RPC line size

	jsonRPCVersion = "2.0"

	// Standard JSON-RPC 2.0 error codes.
	errCodeParseError     = -32700
	errCodeInvalidRequest = -32600
	errCodeMethodNotFound = -32601
	errCodeInvalidParams  = -32602
	errCodeInternalError  = -32603
)

var supportedProtocolVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

// Options configures the Httli MCP stdio server.
// Security-critical runner-lock fields on domain.SecurityPolicy cannot be relaxed via Options.
type Options struct {
	WorkspaceID          string
	AllowCrossWorkspace  bool
	UserID               string
	DefaultEnv           string
	MaxBufferedBodyBytes int64
	AllowedHosts         string
	AllowedCIDRs         []netip.Prefix
	ReadOnly             bool
	ServerName           string
	ServerVersion        string
}

// Server implements a minimal runner-locked JSON-RPC 2.0 MCP server over stdio.
type Server struct {
	store       domain.WorkspaceStore
	runner      domain.Runner
	scrubber    domain.SecretScrubber
	opts        Options
	initialized atomic.Bool
}

// NewServer constructs an MCP stdio server backed by store, runner, and scrubber.
func NewServer(store domain.WorkspaceStore, runner domain.Runner, scrubber domain.SecretScrubber, opts Options) *Server {
	if opts.MaxBufferedBodyBytes <= 0 {
		opts.MaxBufferedBodyBytes = DefaultMaxBufferedBodyBytes
	}
	if strings.TrimSpace(opts.ServerName) == "" {
		opts.ServerName = defaultServerName
	}
	if strings.TrimSpace(opts.ServerVersion) == "" {
		opts.ServerVersion = defaultServerVersion
	}
	if len(opts.AllowedCIDRs) > 0 {
		opts.AllowedCIDRs = append([]netip.Prefix(nil), opts.AllowedCIDRs...)
	}
	return &Server{
		store:    store,
		runner:   runner,
		scrubber: scrubber,
		opts:     opts,
	}
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type initializeParams struct {
	ProtocolVersion string `json:"protocolVersion"`
}

type initializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    serverCapabilities `json:"capabilities"`
	ServerInfo      serverInfo         `json:"serverInfo"`
	Instructions    string             `json:"instructions,omitempty"`
}

type serverCapabilities struct {
	Tools *toolsCapability `json:"tools,omitempty"`
}

type toolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type listToolsResult struct {
	Tools []ToolDefinition `json:"tools"`
}

type callToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Meta      json.RawMessage `json:"_meta,omitempty"`
}

type readLineResult struct {
	line []byte
	err  error
}

// Serve runs the JSON-RPC 2.0 MCP stdio loop, reading newline-delimited messages from r
// and writing JSON-RPC responses to w until EOF, read/write error, or context cancellation.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil {
		return errors.New("mcp: nil reader")
	}
	if w == nil {
		return errors.New("mcp: nil writer")
	}

	lineCh := make(chan readLineResult)
	go func() {
		defer close(lineCh)
		scanner := bufio.NewScanner(r)
		scanner.Buffer(make([]byte, 0, 64*1024), maxRPCMessageBytes)
		for scanner.Scan() {
			raw := append([]byte(nil), scanner.Bytes()...)
			select {
			case lineCh <- readLineResult{line: raw}:
			case <-ctx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil {
			select {
			case lineCh <- readLineResult{err: err}:
			case <-ctx.Done():
			}
		}
	}()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case item, ok := <-lineCh:
			if !ok {
				return nil
			}
			if item.err != nil {
				return fmt.Errorf("mcp: read error: %w", item.err)
			}
			trimmed := bytes.TrimSpace(item.line)
			if len(trimmed) == 0 {
				continue
			}
			resp := s.handleMessage(ctx, trimmed)
			if resp == nil {
				continue
			}
			if err := s.writeResponse(w, resp); err != nil {
				return err
			}
		}
	}
}

// HandleStatelessMessage handles a single JSON-RPC 2.0 MCP request without mutating per-session
// state on Server, making it safe for concurrent HTTP POST /v1/workspaces/{ws}/mcp invocations.
// Returns (responseJSON, true) for requests/errors, or (nil, false) for JSON-RPC notifications.
func (s *Server) HandleStatelessMessage(ctx context.Context, raw []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		resp := s.errorResponse(nil, errCodeInvalidRequest, "invalid request: empty body")
		payload, _ := json.Marshal(resp)
		return payload, true
	}
	resp := s.handleMessageWithMode(ctx, trimmed, true)
	if resp == nil {
		return nil, false
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		fallback := s.errorResponse(resp.ID, errCodeInternalError, fmt.Sprintf("mcp: marshal response: %v", err))
		payload, _ = json.Marshal(fallback)
	}
	return payload, true
}

func (s *Server) handleMessage(ctx context.Context, raw []byte) *jsonRPCResponse {
	return s.handleMessageWithMode(ctx, raw, false)
}

func (s *Server) handleMessageWithMode(ctx context.Context, raw []byte, stateless bool) *jsonRPCResponse {
	var req jsonRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return s.errorResponse(nil, errCodeParseError, "parse error: invalid JSON")
	}

	isNotification := len(req.ID) == 0
	var respID json.RawMessage
	if !isNotification {
		if !isValidJSONRPCID(req.ID) {
			return s.errorResponse(nil, errCodeInvalidRequest, "invalid request: id must be a string, number, or null")
		}
		respID = req.ID
	}

	if req.JSONRPC != jsonRPCVersion || strings.TrimSpace(req.Method) == "" {
		if isNotification {
			return nil
		}
		return s.errorResponse(respID, errCodeInvalidRequest, "invalid request: jsonrpc must be \"2.0\" and method must be non-empty")
	}

	switch req.Method {
	case "notifications/initialized", "initialized":
		if !stateless {
			s.initialized.Store(true)
		}
		if isNotification {
			return nil
		}
		return s.resultResponse(respID, struct{}{})

	case "initialize":
		if isNotification {
			return nil
		}
		res, rpcErr := s.handleInitialize(req.Params)
		if rpcErr != nil {
			return s.errorResponse(respID, rpcErr.Code, rpcErr.Message)
		}
		return s.resultResponse(respID, res)

	case "ping":
		if isNotification {
			return nil
		}
		if err := ensureOptionalObjectParams(req.Params); err != nil {
			return s.errorResponse(respID, errCodeInvalidParams, err.Error())
		}
		return s.resultResponse(respID, struct{}{})

	case "tools/list":
		if isNotification {
			return nil
		}
		if err := ensureOptionalObjectParams(req.Params); err != nil {
			return s.errorResponse(respID, errCodeInvalidParams, err.Error())
		}
		return s.resultResponse(respID, listToolsResult{
			Tools: s.ToolDefinitions(),
		})

	case "tools/call":
		if isNotification {
			return nil
		}
		res, rpcErr := s.handleToolsCall(ctx, req.Params)
		if rpcErr != nil {
			return s.errorResponse(respID, rpcErr.Code, rpcErr.Message)
		}
		return s.resultResponse(respID, res)

	default:
		if isNotification {
			return nil
		}
		return s.errorResponse(respID, errCodeMethodNotFound, fmt.Sprintf("method not found: %s", req.Method))
	}
}

func (s *Server) handleInitialize(rawParams json.RawMessage) (*initializeResult, *jsonRPCError) {
	if err := ensureOptionalObjectParams(rawParams); err != nil {
		return nil, &jsonRPCError{Code: errCodeInvalidParams, Message: err.Error()}
	}
	var params initializeParams
	if len(bytes.TrimSpace(rawParams)) > 0 && !bytes.Equal(bytes.TrimSpace(rawParams), []byte("null")) {
		if err := json.Unmarshal(rawParams, &params); err != nil {
			return nil, &jsonRPCError{Code: errCodeInvalidParams, Message: "invalid initialize params"}
		}
	}

	protoVersion := DefaultProtocolVersion
	if supportedProtocolVersions[params.ProtocolVersion] {
		protoVersion = params.ProtocolVersion
	}

	return &initializeResult{
		ProtocolVersion: protoVersion,
		Capabilities: serverCapabilities{
			Tools: &toolsCapability{
				ListChanged: false,
			},
		},
		ServerInfo: serverInfo{
			Name:    s.opts.ServerName,
			Version: s.opts.ServerVersion,
		},
		Instructions: "Runner-locked Httli MCP server. Only saved collection requests may be inspected or executed; ad-hoc URLs and request mutations are prohibited.",
	}, nil
}

func (s *Server) handleToolsCall(ctx context.Context, rawParams json.RawMessage) (*CallToolResult, *jsonRPCError) {
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		return nil, &jsonRPCError{Code: errCodeInvalidParams, Message: "tools/call params must be a JSON object"}
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return nil, &jsonRPCError{Code: errCodeInvalidParams, Message: "invalid tools/call params"}
	}
	for k := range rawMap {
		if k != "name" && k != "arguments" && k != "_meta" {
			return nil, &jsonRPCError{Code: errCodeInvalidParams, Message: fmt.Sprintf("unknown tools/call parameter %q", k)}
		}
	}

	var params callToolParams
	if err := json.Unmarshal(trimmed, &params); err != nil {
		return nil, &jsonRPCError{Code: errCodeInvalidParams, Message: "invalid tools/call params"}
	}
	if strings.TrimSpace(params.Name) == "" {
		return nil, &jsonRPCError{Code: errCodeInvalidParams, Message: "tools/call requires non-empty tool name"}
	}

	return s.dispatchTool(ctx, params.Name, params.Arguments)
}

func (s *Server) resultResponse(id json.RawMessage, result any) *jsonRPCResponse {
	return &jsonRPCResponse{
		JSONRPC: jsonRPCVersion,
		ID:      id,
		Result:  result,
	}
}

func (s *Server) errorResponse(id json.RawMessage, code int, msg string) *jsonRPCResponse {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &jsonRPCResponse{
		JSONRPC: jsonRPCVersion,
		ID:      id,
		Error: &jsonRPCError{
			Code:    code,
			Message: s.scrubString(msg),
		},
	}
}

func (s *Server) writeResponse(w io.Writer, resp *jsonRPCResponse) error {
	payload, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("mcp: marshal response: %w", err)
	}
	payload = append(payload, '\n')
	_, err = w.Write(payload)
	return err
}

func isValidJSONRPCID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	if trimmed[0] == '"' {
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	}
	if trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9') {
		var n json.Number
		return json.Unmarshal(trimmed, &n) == nil
	}
	return false
}

func ensureOptionalObjectParams(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] != '{' {
		return errors.New("params must be a JSON object")
	}
	var m map[string]json.RawMessage
	return json.Unmarshal(trimmed, &m)
}
