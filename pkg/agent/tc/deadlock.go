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

package tc

import (
	"fmt"
	"sort"
	"strings"
)

// WaitForEdge records either a durable lock owner or an older FIFO waiter
// preventing another transaction from registering its branch.
type WaitForEdge struct {
	FromXID string `json:"from_xid"`
	ToXID   string `json:"to_xid"`
	LockKey string `json:"lock_key"`
	Kind    string `json:"kind"`
}

// DeadlockCycleError selects the request that closes a wait-for cycle as its
// victim. It remains a lock conflict for callers with existing rollback logic.
type DeadlockCycleError struct {
	VictimXID string        `json:"victim_xid"`
	Cycle     []WaitForEdge `json:"cycle"`
}

func (e *DeadlockCycleError) Error() string {
	var text strings.Builder
	text.WriteString("DeadlockCycleError: ")
	for index, edge := range e.Cycle {
		if index == 0 {
			text.WriteString(edge.FromXID)
		}
		fmt.Fprintf(&text, " ->(lock:%s)-> %s", edge.LockKey, edge.ToXID)
	}
	fmt.Fprintf(&text, "; victim=%s", e.VictimXID)
	return text.String()
}

func (e *DeadlockCycleError) Unwrap() error { return ErrLockConflict }

// DetectDeadlockCycle runs a deterministic DFS for a cycle containing start.
// The supplied graph is never mutated; unrelated cycles do not select start.
func DetectDeadlockCycle(edges []WaitForEdge, start string) []WaitForEdge {
	ordered := append([]WaitForEdge(nil), edges...)
	sortWaitForEdges(ordered)
	adjacency := make(map[string][]WaitForEdge)
	for _, edge := range ordered {
		if edge.FromXID != edge.ToXID {
			adjacency[edge.FromXID] = append(adjacency[edge.FromXID], edge)
		}
	}
	visited := map[string]bool{start: true}
	var visit func(string, []WaitForEdge) []WaitForEdge
	visit = func(current string, path []WaitForEdge) []WaitForEdge {
		for _, edge := range adjacency[current] {
			next := append(path, edge)
			if edge.ToXID == start {
				return append([]WaitForEdge(nil), next...)
			}
			if !visited[edge.ToXID] {
				visited[edge.ToXID] = true
				if cycle := visit(edge.ToXID, next); cycle != nil {
					return cycle
				}
			}
		}
		return nil
	}
	return visit(start, nil)
}

func sortWaitForEdges(edges []WaitForEdge) {
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.FromXID != b.FromXID {
			return a.FromXID < b.FromXID
		}
		if a.ToXID != b.ToXID {
			return a.ToXID < b.ToXID
		}
		if a.LockKey != b.LockKey {
			return a.LockKey < b.LockKey
		}
		return a.Kind < b.Kind
	})
}
