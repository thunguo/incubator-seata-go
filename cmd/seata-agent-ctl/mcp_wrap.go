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

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/mcp"
)

func wrapMCPConfig(ctx context.Context, out io.Writer, input, output, manifest string, timeout time.Duration) error {
	if input == "" || output == "" || manifest == "" {
		return errors.New("mcp wrap requires --input, --output, and --manifest")
	}
	if timeout < time.Millisecond || timeout > 5*time.Minute {
		return errors.New("--timeout must be between 1ms and 5m")
	}
	discovery, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	result, err := mcp.WrapConfig(discovery, input, output, manifest)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrapped MCP client configuration: %s\nTransactional manifest: %s\nDiscovered tools: %d\n", cleanCell(result.OutputPath), cleanCell(result.ManifestPath), len(result.Manifest.Tools))
	for _, note := range result.ReviewNotes {
		fmt.Fprintf(out, "Review: %s\n", cleanCell(note))
	}
	fmt.Fprintln(out, "Proxy console addresses are written to daemon logs; use --addr to inspect a specific MCP proxy.")
	return nil
}
