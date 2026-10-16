/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Package config defines the daemon's validated configuration contract.
package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

type TC struct {
	Mode              string        `yaml:"mode" json:"mode"`
	Address           string        `yaml:"address" json:"address"`
	RecoveryInterval  time.Duration `yaml:"recovery_interval" json:"recovery_interval"`
	MaxRetries        int           `yaml:"max_retries" json:"max_retries"`
	AllowPortFallback bool          `yaml:"allow_port_fallback" json:"allow_port_fallback"`
	LockWaitTimeoutMS int64         `yaml:"lock_wait_timeout_ms" json:"lock_wait_timeout_ms"`
}

type SQLDataSource struct {
	Driver string `yaml:"driver" json:"driver"`
	DSN    string `yaml:"dsn" json:"-"`
}

type Config struct {
	StorePath          string                   `yaml:"store_path" json:"store_path"`
	MasterKeyPath      string                   `yaml:"master_key_path" json:"-"`
	ShadowDir          string                   `yaml:"shadow_dir" json:"shadow_dir"`
	SocketPath         string                   `yaml:"socket_path" json:"socket_path"`
	GRPCAddress        string                   `yaml:"grpc_address" json:"grpc_address"`
	HTTPAddress        string                   `yaml:"http_address" json:"http_address"`
	TC                 TC                       `yaml:"tc" json:"tc"`
	SQLDataSources     map[string]SQLDataSource `yaml:"sql_data_sources" json:"-"`
	CallbackTimeout    time.Duration            `yaml:"callback_timeout" json:"callback_timeout"`
	TransactionTimeout time.Duration            `yaml:"transaction_timeout" json:"transaction_timeout"`
	MCPManifest        string                   `yaml:"mcp_manifest" json:"mcp_manifest"`
	Runtime            *ZeroConfigPaths         `yaml:"-" json:"-"`
	SilentDaemon       bool                     `yaml:"-" json:"-"`
}

func Default() Config {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	base := filepath.Join(home, ".seata-agent")
	return Config{
		StorePath: filepath.Join(base, "seata_agent.db"), MasterKeyPath: filepath.Join(base, "master.key"),
		ShadowDir: filepath.Join(base, "shadow"), SocketPath: "/tmp/seata-agent.sock", HTTPAddress: "127.0.0.1:18092",
		TC:              TC{Mode: "standalone", Address: "127.0.0.1:18091", RecoveryInterval: time.Second, MaxRetries: 10, LockWaitTimeoutMS: 250},
		CallbackTimeout: 30 * time.Second, TransactionTimeout: time.Minute, SQLDataSources: make(map[string]SQLDataSource),
	}
}

func Load(path string) (Config, error) {
	c := Default()
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return c, err
		}
		defer f.Close()
		d := yaml.NewDecoder(f)
		d.KnownFields(true)
		if err := d.Decode(&c); err != nil {
			return c, fmt.Errorf("read agent config: %w", err)
		}
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if c.TC.Mode != "standalone" && c.TC.Mode != "remote" {
		return fmt.Errorf("tc.mode must be standalone or remote")
	}
	if c.StorePath == "" || c.MasterKeyPath == "" || c.ShadowDir == "" {
		return fmt.Errorf("store, key and shadow paths are required")
	}
	if c.SocketPath == "" && c.GRPCAddress == "" {
		return fmt.Errorf("a gRPC socket or address is required")
	}
	if c.CallbackTimeout <= 0 || c.TransactionTimeout <= 0 || c.TC.RecoveryInterval <= 0 || c.TC.MaxRetries < 1 {
		return fmt.Errorf("timeouts and retry limits must be positive")
	}
	if c.TC.LockWaitTimeoutMS < 0 || c.TC.LockWaitTimeoutMS > int64((24*time.Hour)/time.Millisecond) {
		return fmt.Errorf("lock wait timeout must be between zero and 24 hours")
	}
	for _, item := range []struct {
		addr  string
		local bool
	}{{c.TC.Address, c.TC.Mode == "standalone"}, {c.GRPCAddress, true}, {c.HTTPAddress, true}} {
		if item.addr == "" {
			continue
		}
		host, _, err := net.SplitHostPort(item.addr)
		if err != nil {
			return fmt.Errorf("invalid address %q: %w", item.addr, err)
		}
		ip := net.ParseIP(host)
		if item.local && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("agent listeners require a loopback IP: %q", item.addr)
		}
	}
	return nil
}
