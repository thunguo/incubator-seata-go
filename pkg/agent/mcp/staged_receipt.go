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
	"strings"
)

// MCP callbacks retain the complete provider result, including content and
// metadata. Its business output is under structuredContent, so references
// returned to an MCP caller must address that durable result namespace.
func mcpStagedReceipt(raw string, branchID int64) (any, error) {
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	var receipt any
	if err := decoder.Decode(&receipt); err != nil {
		return nil, err
	}
	prefix := fmt.Sprintf("__seata_ref://branch_%d/$.", branchID)
	var rewrite func(any) any
	rewrite = func(value any) any {
		switch typed := value.(type) {
		case string:
			return strings.ReplaceAll(typed, prefix, prefix+"structuredContent.")
		case map[string]any:
			for name, item := range typed {
				typed[name] = rewrite(item)
			}
		case []any:
			for i, item := range typed {
				typed[i] = rewrite(item)
			}
		}
		return value
	}
	return rewrite(receipt), nil
}
