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
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type StdioClient struct {
	*rpcPeer
	process   *exec.Cmd
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	cancel    context.CancelFunc
	writeMu   sync.Mutex
	closeOnce sync.Once
	done      chan struct{}
}

func StartStdioClient(ctx context.Context, cfg UpstreamConfig, stderr io.Writer) (*StdioClient, error) {
	if cfg.Transport != "stdio" || cfg.Command == "" {
		return nil, errors.New("stdio upstream requires a command")
	}
	if cfg.ProtocolVersion == "" {
		cfg.ProtocolVersion = "2025-11-25"
	}
	if !supportedProtocol(cfg.ProtocolVersion) {
		return nil, errors.New("unsupported MCP protocol version")
	}
	processCtx, cancel := context.WithCancel(ctx)
	command := cfg.Command
	if configuredPath, exists := cfg.Env["PATH"]; exists && !strings.ContainsRune(command, filepath.Separator) {
		command = ""
		for _, directory := range filepath.SplitList(configuredPath) {
			candidate := filepath.Join(directory, cfg.Command)
			if !filepath.IsAbs(candidate) && cfg.WorkDir != "" {
				candidate = filepath.Join(cfg.WorkDir, candidate)
			}
			if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
				command, err = filepath.Abs(candidate)
				if err != nil {
					cancel()
					return nil, err
				}
				break
			}
		}
		if command == "" {
			cancel()
			return nil, errors.New("upstream command is absent from its configured PATH")
		}
	}
	cmd := exec.CommandContext(processCtx, command, cfg.Args...)
	cmd.Dir = cfg.WorkDir
	cmd.Env = os.Environ()
	for key, value := range cfg.Env {
		if key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(value, '\x00') {
			cancel()
			return nil, errors.New("invalid upstream environment variable")
		}
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	if stderr == nil {
		stderr = io.Discard
	}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		cancel()
		return nil, err
	}
	c := &StdioClient{process: cmd, stdin: stdin, stdout: stdout, cancel: cancel, done: make(chan struct{})}
	c.rpcPeer = newRPCPeer(func(ctx context.Context, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		if deadline, ok := ctx.Deadline(); ok {
			if file, ok := c.stdin.(*os.File); ok {
				_ = file.SetWriteDeadline(deadline)
				defer file.SetWriteDeadline(time.Time{})
			}
		}
		_, err := c.stdin.Write(append(append([]byte(nil), raw...), '\n'))
		return err
	})
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		cancel()
		return nil, err
	}
	go func() {
		defer close(c.done)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 4096), MaxMessageBytes)
		for scanner.Scan() {
			if err := c.rpcPeer.receive(processCtx, scanner.Bytes()); err != nil {
				c.rpcPeer.fail(err)
				cancel()
				break
			}
		}
		cause := scanner.Err()
		if cause == nil {
			cause = io.EOF
		}
		c.rpcPeer.fail(cause)
		_ = stdout.Close()
		cancel()
		_ = cmd.Wait()
	}()
	if err := initializeUpstream(ctx, c, cfg.ProtocolVersion); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (c *StdioClient) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		_ = c.stdin.Close()
		_ = c.stdout.Close()
		c.rpcPeer.fail(errors.New("stdio MCP upstream closed"))
		<-c.done
	})
	return nil
}
