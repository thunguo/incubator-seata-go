// Licensed to the Apache Software Foundation (ASF) under one or more
// contributor license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright ownership.
// The ASF licenses this file to You under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance with
// the License. You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type HTTPClient struct {
	*rpcPeer
	cfg       UpstreamConfig
	client    *http.Client
	base      *url.URL
	endpoint  *url.URL
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	sessionID string
	legacy    bool
	closeOnce sync.Once
	stream    io.ReadCloser
}

func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func NewHTTPClient(ctx context.Context, cfg UpstreamConfig, client *http.Client) (*HTTPClient, error) {
	if cfg.Transport != "sse" && cfg.Transport != "streamable_http" {
		return nil, errors.New("HTTP upstream transport must be sse or streamable_http")
	}
	base, err := url.Parse(cfg.URL)
	if err != nil || base.Host == "" || base.User != nil || base.Fragment != "" || base.Scheme != "http" && base.Scheme != "https" {
		return nil, errors.New("invalid HTTP MCP upstream URL")
	}
	if cfg.ProtocolVersion == "" {
		cfg.ProtocolVersion = "2025-11-25"
		if cfg.Transport == "sse" {
			cfg.ProtocolVersion = "2024-11-05"
		}
	}
	if !supportedProtocol(cfg.ProtocolVersion) {
		return nil, errors.New("unsupported MCP protocol version")
	}
	if client == nil {
		client = http.DefaultClient
	}
	copyClient := *client
	copyClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(base, req.URL) || len(via) > 10 {
			return errors.New("cross-origin MCP redirect is forbidden")
		}
		return nil
	}
	lifetime, cancel := context.WithCancel(ctx)
	h := &HTTPClient{cfg: cfg, client: &copyClient, base: base, endpoint: base, ctx: lifetime, cancel: cancel, legacy: cfg.Transport == "sse"}
	h.rpcPeer = newRPCPeer(h.post)
	if h.legacy {
		ready := make(chan error, 1)
		go h.openLegacy(ready)
		startup, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		select {
		case err := <-ready:
			if err != nil {
				_ = h.Close()
				return nil, err
			}
		case <-startup.Done():
			_ = h.Close()
			return nil, startup.Err()
		}
	}
	if err := initializeUpstream(ctx, h, cfg.ProtocolVersion); err != nil {
		_ = h.Close()
		return nil, err
	}
	return h, nil
}

func (h *HTTPClient) headers(request *http.Request) {
	for key, value := range h.cfg.Headers {
		request.Header.Set(key, value)
	}
	request.Header.Set("MCP-Protocol-Version", h.cfg.ProtocolVersion)
	h.mu.Lock()
	if h.sessionID != "" {
		request.Header.Set("MCP-Session-Id", h.sessionID)
	}
	h.mu.Unlock()
}

func (h *HTTPClient) post(ctx context.Context, raw []byte) error {
	h.mu.Lock()
	endpoint := h.endpoint.String()
	h.mu.Unlock()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	h.headers(request)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	response, err := h.client.Do(request)
	if err != nil {
		return err
	}
	if response.StatusCode == http.StatusAccepted {
		_ = response.Body.Close()
		var sent rpcMessage
		_ = json.Unmarshal(raw, &sent)
		if !h.legacy && hasID(sent.ID) && sent.Method != "" {
			return errors.New("streamable HTTP request returned 202 without a response stream")
		}
		return nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_ = response.Body.Close()
		return fmt.Errorf("MCP upstream HTTP status %d", response.StatusCode)
	}
	if version := response.Header.Get("MCP-Protocol-Version"); version != "" && !supportedProtocol(version) {
		_ = response.Body.Close()
		return errors.New("upstream returned unsupported MCP protocol version")
	}
	if session := response.Header.Get("MCP-Session-Id"); session != "" {
		if len(session) > 256 || strings.IndexFunc(session, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
			_ = response.Body.Close()
			return errors.New("invalid upstream MCP session ID")
		}
		h.mu.Lock()
		h.sessionID = session
		h.mu.Unlock()
	}
	go func() {
		defer response.Body.Close()
		content, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
		var err error
		switch content {
		case "application/json":
			var data []byte
			data, err = io.ReadAll(io.LimitReader(response.Body, MaxMessageBytes+1))
			if err == nil {
				err = h.rpcPeer.receive(ctx, data)
			}
		case "text/event-stream":
			err = readSSE(response.Body, func(event, data string) error {
				if data != "" && (event == "message" || event == "") {
					return h.rpcPeer.receive(ctx, []byte(data))
				}
				return nil
			})
		default:
			err = errors.New("MCP upstream response has unsupported content type")
		}
		if err != nil {
			h.rpcPeer.fail(err)
		}
	}()
	return nil
}

func (h *HTTPClient) openLegacy(ready chan<- error) {
	var notify sync.Once
	report := func(err error) { notify.Do(func() { ready <- err }) }
	request, err := http.NewRequestWithContext(h.ctx, http.MethodGet, h.base.String(), nil)
	if err != nil {
		report(err)
		return
	}
	h.headers(request)
	request.Header.Set("Accept", "text/event-stream")
	response, err := h.client.Do(request)
	if err != nil {
		report(err)
		return
	}
	defer response.Body.Close()
	content, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || content != "text/event-stream" {
		report(errors.New("legacy MCP endpoint did not open an SSE stream"))
		return
	}
	h.mu.Lock()
	h.stream = response.Body
	h.mu.Unlock()
	err = readSSE(response.Body, func(event, data string) error {
		if event == "endpoint" {
			reference, err := url.Parse(data)
			if err != nil {
				return err
			}
			endpoint := h.base.ResolveReference(reference)
			if endpoint.User != nil || endpoint.Fragment != "" || !sameOrigin(h.base, endpoint) {
				return errors.New("legacy MCP discovered cross-origin message endpoint")
			}
			h.mu.Lock()
			h.endpoint = endpoint
			h.mu.Unlock()
			report(nil)
			return nil
		}
		if event == "message" || event == "" {
			if data != "" {
				return h.rpcPeer.receive(h.ctx, []byte(data))
			}
		}
		return nil
	})
	if err == nil {
		err = io.EOF
	}
	report(err)
	h.rpcPeer.fail(err)
}

func readSSE(reader io.Reader, receive func(string, string) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), MaxMessageBytes)
	var event string
	var data []string
	size := 0
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if len(data) != 0 {
				if err := receive(event, strings.Join(data, "\n")); err != nil {
					return err
				}
			}
			event, data, size = "", nil, 0
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		value := ""
		if len(parts) == 2 {
			value = strings.TrimPrefix(parts[1], " ")
		}
		switch parts[0] {
		case "event":
			event = value
		case "data":
			size += len(value) + 1
			if size > MaxMessageBytes {
				return errors.New("MCP SSE event exceeds size limit")
			}
			data = append(data, value)
		}
	}
	return scanner.Err()
}

func (h *HTTPClient) Close() error {
	h.closeOnce.Do(func() {
		h.cancel()
		h.mu.Lock()
		if h.stream != nil {
			_ = h.stream.Close()
		}
		h.mu.Unlock()
		h.rpcPeer.fail(errors.New("HTTP MCP upstream closed"))
	})
	return nil
}
