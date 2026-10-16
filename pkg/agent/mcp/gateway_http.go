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
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Handler supports a streamable HTTP endpoint at /mcp (or /), and the legacy
// endpoint pair /sse and /messages. Mount it under a prefix with StripPrefix.
func (g *Gateway) Handler() http.Handler { return http.HandlerFunc(g.serveHTTP) }

func localHost(host string) bool {
	u, err := url.Parse("http://" + host)
	if err != nil || u.User != nil || u.Host != host || u.Path != "" {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

func validDownstreamOrigin(request *http.Request) bool {
	if !localHost(request.Host) {
		return false
	}
	origin := request.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return false
	}
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	return sameOrigin(u, &url.URL{Scheme: scheme, Host: request.Host})
}

func (g *Gateway) serveHTTP(writer http.ResponseWriter, request *http.Request) {
	if !validDownstreamOrigin(request) {
		http.Error(writer, "MCP Host or Origin is not allowed", http.StatusForbidden)
		return
	}
	if version := request.Header.Get("MCP-Protocol-Version"); version != "" && !supportedProtocol(version) {
		http.Error(writer, "unsupported MCP protocol version", http.StatusBadRequest)
		return
	}
	if request.Method == http.MethodGet && request.URL.Path == "/sse" {
		g.serveLegacyStream(writer, request)
		return
	}
	legacy := request.URL.Path == "/messages"
	if request.URL.Path != "/" && request.URL.Path != "/mcp" && !legacy {
		http.NotFound(writer, request)
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", "POST")
		http.Error(writer, "method not supported", http.StatusMethodNotAllowed)
		return
	}
	content, _, _ := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if content != "application/json" {
		http.Error(writer, "JSON-RPC requires application/json", http.StatusUnsupportedMediaType)
		return
	}
	data, err := io.ReadAll(io.LimitReader(request.Body, MaxMessageBytes+1))
	if err != nil || len(data) > MaxMessageBytes {
		http.Error(writer, "MCP message exceeds size limit", http.StatusRequestEntityTooLarge)
		return
	}
	token := request.Header.Get("MCP-Session-Id")
	if legacy {
		token = request.URL.Query().Get("session")
	}
	var message rpcMessage
	if json.Unmarshal(data, &message) != nil {
		http.Error(writer, "invalid JSON-RPC", http.StatusBadRequest)
		return
	}
	if token == "" && message.Method != "initialize" {
		http.Error(writer, "MCP session is required", http.StatusBadRequest)
		return
	}
	if token != "" {
		if _, err := g.client(token, false); err != nil {
			http.Error(writer, "MCP session does not exist", http.StatusNotFound)
			return
		}
	}
	var output chan []byte
	if legacy {
		g.streamsMu.Lock()
		output = g.streams[token]
		g.streamsMu.Unlock()
		if output == nil {
			http.Error(writer, "SSE connection is not open", http.StatusNotFound)
			return
		}
	}
	// A disconnected HTTP client does not cancel an already-running tool. Its
	// durable outcome is still reported and can be recovered by the same session.
	response, nextToken := g.process(g.ctx, token, data)
	if legacy {
		if response != nil {
			select {
			case output <- response:
			case <-request.Context().Done():
			case <-g.ctx.Done():
			}
		}
		writer.WriteHeader(http.StatusAccepted)
		return
	}
	if nextToken != "" {
		writer.Header().Set("MCP-Session-Id", nextToken)
	}
	if response == nil {
		writer.WriteHeader(http.StatusAccepted)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	_, _ = writer.Write(response)
}

func (g *Gateway) serveLegacyStream(writer http.ResponseWriter, request *http.Request) {
	flusher, ok := writer.(http.Flusher)
	if !ok {
		http.Error(writer, "SSE streaming is unavailable", http.StatusInternalServerError)
		return
	}
	token := request.URL.Query().Get("session")
	if token == "" {
		token = request.Header.Get("MCP-Session-Id")
	}
	c, err := g.client(token, true)
	if err != nil {
		http.Error(writer, "MCP session does not exist", http.StatusNotFound)
		return
	}
	token = c.Token
	output := make(chan []byte, 64)
	g.streamsMu.Lock()
	g.streams[token] = output
	g.streamsMu.Unlock()
	defer func() {
		g.streamsMu.Lock()
		if g.streams[token] == output {
			delete(g.streams, token)
		}
		g.streamsMu.Unlock()
	}()
	writer.Header().Set("Content-Type", "text/event-stream")
	writer.Header().Set("Cache-Control", "no-cache")
	writer.Header().Set("MCP-Session-Id", token)
	// A relative URI preserves a daemon's mount prefix after StripPrefix.
	_, _ = fmt.Fprintf(writer, "event: endpoint\ndata: messages?session=%s\n\n", url.QueryEscape(token))
	flusher.Flush()
	for {
		select {
		case message := <-output:
			if _, err := fmt.Fprintf(writer, "event: message\ndata: %s\n\n", message); err != nil {
				return
			}
			flusher.Flush()
		case <-request.Context().Done():
			return
		case <-g.ctx.Done():
			return
		}
	}
}
