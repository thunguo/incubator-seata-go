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

package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// PrepareMCPProxyConfig gives one aggregate stdio manifest a durable private
// runtime. All upstreams in that manifest use the same TC and lock manager.
// A second stdio host must use another manifest path, because its stdin/stdout
// cannot be multiplexed onto the first host's process.
func PrepareMCPProxyConfig(manifest string) (Config, error) {
	if manifest == "" {
		return Config{}, errors.New("mcp-proxy requires --mcp-manifest")
	}
	absolute, err := filepath.Abs(manifest)
	if err != nil {
		return Config{}, err
	}
	c, home, err := PrepareZeroConfig()
	if err != nil {
		return Config{}, err
	}
	identity := fmt.Sprintf("%x", sha256.Sum256([]byte(absolute)))[:20]
	parent := filepath.Join(home.BaseDir, "mcp")
	if err := privateZeroConfigDirectory(parent); err != nil {
		return Config{}, err
	}
	base := filepath.Join(parent, identity)
	p := &ZeroConfigPaths{BaseDir: base, DataDir: filepath.Join(base, "data"), ShadowDir: filepath.Join(base, "shadow"), LogsDir: filepath.Join(base, "logs"), RunDir: filepath.Join(base, "run")}
	p.PIDPath, p.MetadataPath = filepath.Join(p.RunDir, "daemon.pid"), filepath.Join(p.RunDir, "daemon.json")
	p.LogPath = filepath.Join(p.LogsDir, "daemon.log")
	for _, path := range []string{p.BaseDir, p.DataDir, p.ShadowDir, p.LogsDir, p.RunDir} {
		if err := privateZeroConfigDirectory(path); err != nil {
			return Config{}, err
		}
	}
	c.StorePath, c.ShadowDir, c.Runtime = filepath.Join(p.DataDir, "seata_agent.db"), p.ShadowDir, p
	c.SocketPath = fmt.Sprintf("/tmp/seata-agent-mcp-%d-%s.sock", os.Geteuid(), identity)
	c.MCPManifest = absolute
	business := filepath.Join(p.DataDir, "business.sqlite")
	c.SQLDataSources = map[string]SQLDataSource{"default": {Driver: "sqlite3", DSN: business + "?_busy_timeout=5000"}}
	for _, path := range []string{c.StorePath, business, p.LogPath} {
		if err := privateZeroConfigFile(path); err != nil {
			return Config{}, err
		}
	}
	return c, c.Validate()
}
