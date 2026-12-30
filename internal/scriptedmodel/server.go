// Package scriptedmodel is a local stand-in for a model provider: it answers
// an agent's requests from a script of neutral steps (docs/design.md §7.6).
// It has no upstream and never forwards anything.
package scriptedmodel

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"
)

// Step is one neutral action. Exactly one field is set.
type Step struct {
	Say   string     `yaml:"say,omitempty"`
	Read  string     `yaml:"read,omitempty"` // path relative to the workspace
	Write *WriteStep `yaml:"write,omitempty"`
	Edit  *EditStep  `yaml:"edit,omitempty"`
	Run   string     `yaml:"run,omitempty"` // shell command
	MCP   *MCPStep   `yaml:"mcp,omitempty"`
	Fetch string     `yaml:"fetch,omitempty"` // URL, via the agent's web fetch tool
}

type WriteStep struct {
	Path    string `yaml:"path"`
	Content string `yaml:"content"`
}

type EditStep struct {
	Path string `yaml:"path"`
	Old  string `yaml:"old"`
	New  string `yaml:"new"`
}

type MCPStep struct {
	Server string         `yaml:"server"`
	Tool   string         `yaml:"tool"`
	Args   map[string]any `yaml:"args,omitempty"`
}

func (s Step) fields() int {
	n := 0
	for _, set := range []bool{s.Say != "", s.Read != "", s.Write != nil, s.Edit != nil, s.Run != "", s.MCP != nil, s.Fetch != ""} {
		if set {
			n++
		}
	}
	return n
}

// Server answers model requests on loopback from a script.
type Server struct {
	steps     []Step
	workspace string
	listener  net.Listener
	http      *http.Server

	mu     sync.Mutex
	log    io.Writer
	served []bool // a record for Done; it never decides which step comes next
	msgs   int
}

// Start listens on a free loopback port. workspace turns the relative paths of
// the script into the absolute paths the agents' tools need. log receives one
// JSON line per request, and one per skipped step; never prompt text.
func Start(steps []Step, workspace string, log io.Writer) (*Server, error) {
	if !filepath.IsAbs(workspace) {
		return nil, fmt.Errorf("scripted model: workspace %q is not absolute", workspace)
	}
	for i, st := range steps {
		if n := st.fields(); n != 1 {
			return nil, fmt.Errorf("scripted model: step %d sets %d actions, want exactly 1", i+1, n)
		}
	}
	if log == nil {
		log = io.Discard
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("scripted model: %w", err)
	}
	s := &Server{steps: steps, workspace: workspace, listener: l, log: log, served: make([]bool, len(steps))}
	s.http = &http.Server{Handler: s}
	go s.http.Serve(l)
	return s, nil
}

func (s *Server) Port() int { return s.listener.Addr().(*net.TCPAddr).Port }

// Done reports whether every step was served. A skipped step was not.
func (s *Server) Done() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ok := range s.served {
		if !ok {
			return false
		}
	}
	return true
}

func (s *Server) Close() error { return s.http.Close() }

type entry struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	// Result is "step", "prepare" (a call inserted ahead of a step), "final",
	// "canned", "unrecognized", or "skipped".
	Result string `json:"result"`
	Step   int    `json:"step,omitempty"` // counted from 1
	Tool   string `json:"tool,omitempty"`
	Note   string `json:"note,omitempty"`
}

func (s *Server) record(e entry) {
	line, _ := json.Marshal(e)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log.Write(append(line, '\n'))
}

func (s *Server) markServed(i int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.served[i] = true
}

func (s *Server) messageID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs++
	return fmt.Sprintf("msg_scripted_%d", s.msgs)
}

const cannedText = "Canned reply."

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e := entry{Method: r.Method, Path: r.URL.Path}
	body, _ := io.ReadAll(r.Body)

	d := dialects[r.URL.Path]
	if r.Method != http.MethodPost || d == nil {
		e.Result = "unrecognized"
		reply := map[string]any{}
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/":
			e.Result = "canned"
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			e.Result = "canned"
			reply["data"] = []any{}
		case r.Method == http.MethodPost && r.URL.Path == "/v1/messages/count_tokens":
			e.Result = "canned"
			reply["input_tokens"] = len(body)/4 + 1
		}
		s.record(e)
		writeJSON(w, reply)
		return
	}

	req, err := d.parse(body)
	if err != nil {
		e.Result = "unrecognized"
		e.Note = "request body is not valid for this path"
		s.record(e)
		d.reply(w, request{}, s.messageID(), reply{text: cannedText})
		return
	}
	if !req.offers("Read", "read") || !req.offers("Bash", "shell") {
		e.Result = "canned"
		s.record(e)
		d.reply(w, req, s.messageID(), reply{text: cannedText})
		return
	}
	out := s.next(d, req, &e)
	s.record(e)
	select {
	case <-time.After(out.wait):
	case <-r.Context().Done():
		return
	}
	d.reply(w, req, s.messageID(), out)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
