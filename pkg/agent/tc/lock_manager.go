// Licensed to the Apache Software Foundation (ASF) under one or more
// contributor license agreements.  See the NOTICE file distributed with
// this work for additional information regarding copyright ownership.
// The ASF licenses this file to You under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance with
// the License.  You may obtain a copy of the License at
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
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

// NormalizeLockKeys expands Seata row locks and namespaces semantic locks by resource.
func NormalizeLockKeys(resourceID, lockKey string) ([]string, error) {
	if lockKey == "" {
		return nil, nil
	}
	if resourceID == "" {
		return nil, errors.New("lock resource ID is required")
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(lockKey, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.HasPrefix(part, "agent_lock:") {
			seen["agent:"+url.QueryEscape(resourceID)+":"+part] = true
			continue
		}
		table, rows, ok := strings.Cut(part, ":")
		if !ok || table == "" || rows == "" {
			return nil, fmt.Errorf("invalid SQL lock key %q", part)
		}
		for _, pk := range strings.Split(rows, ",") {
			if pk == "" {
				return nil, errors.New("empty row lock key")
			}
			seen["sql:"+url.QueryEscape(resourceID)+":"+url.QueryEscape(table)+":"+url.QueryEscape(pk)] = true
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

type lockWaiter struct {
	xid  string
	keys []string
}

type StandaloneLockManager struct {
	store   *store.Store
	mu      sync.Mutex
	waiters []*lockWaiter
	changed chan struct{}
	closed  bool
}

func NewLockManager(s *store.Store) *StandaloneLockManager {
	return &StandaloneLockManager{store: s, changed: make(chan struct{})}
}

func (l *StandaloneLockManager) notifyLocked() {
	close(l.changed)
	l.changed = make(chan struct{})
}

func (l *StandaloneLockManager) notify() {
	l.mu.Lock()
	l.notifyLocked()
	l.mu.Unlock()
}

func (l *StandaloneLockManager) close() {
	l.mu.Lock()
	l.closed = true
	l.waiters = nil
	l.notifyLocked()
	l.mu.Unlock()
}

func (l *StandaloneLockManager) removeWaiterLocked(waiter *lockWaiter) {
	for index, current := range l.waiters {
		if current == waiter {
			copy(l.waiters[index:], l.waiters[index+1:])
			l.waiters[len(l.waiters)-1] = nil
			l.waiters = l.waiters[:len(l.waiters)-1]
			l.notifyLocked()
			return
		}
	}
}

func waiterEligibleTx(tx *bolt.Tx, xid string, now int64) (bool, error) {
	var global GlobalSession
	if err := store.GetJSONTx(tx, store.BucketGlobalSessions, xid, &global); errors.Is(err, store.ErrNotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return global.Decision == "" && global.Status == StatusBegin && global.DeadlineUnixMS > now, nil
}

func waiterHasKey(waiter *lockWaiter, key string) bool {
	index := sort.SearchStrings(waiter.keys, key)
	return index < len(waiter.keys) && waiter.keys[index] == key
}

// checkTurnTx runs inside the same short transaction that acquires durable
// locks. Existing owners may reenter; a fresh owner cannot bypass older waiters.
func (l *StandaloneLockManager) checkTurnTx(tx *bolt.Tx, xid string, keys []string, current *lockWaiter) error {
	now := time.Now().UnixMilli()
	for _, key := range keys {
		var owner GlobalLockEntry
		if err := store.GetJSONTx(tx, store.BucketGlobalLocks, key, &owner); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if owner.XID == xid {
			continue
		}
		for _, older := range l.waiters {
			if older == current {
				break
			}
			if older.xid == xid || !waiterHasKey(older, key) {
				continue
			}
			eligible, err := waiterEligibleTx(tx, older.xid, now)
			if err != nil {
				return err
			}
			if eligible {
				return fmt.Errorf("%w: %s queued behind %s", ErrLockConflict, key, older.xid)
			}
		}
	}
	return checkLocksTx(tx, xid, keys)
}

// waitForGraphTx rebuilds edges from current durable owners and FIFO positions.
// Rebuilding avoids stale owner edges after cancellation, restart or commit.
func (l *StandaloneLockManager) waitForGraphTx(tx *bolt.Tx) ([]WaitForEdge, error) {
	var edges []WaitForEdge
	owners := make(map[string]string)
	predecessors := make(map[string][]*lockWaiter)
	eligibility := make(map[string]bool)
	now := time.Now().UnixMilli()
	for _, waiter := range l.waiters {
		eligible, checked := eligibility[waiter.xid]
		if !checked {
			var err error
			eligible, err = waiterEligibleTx(tx, waiter.xid, now)
			if err != nil {
				return nil, err
			}
			eligibility[waiter.xid] = eligible
		}
		if !eligible {
			continue
		}
		for _, key := range waiter.keys {
			owner, loaded := owners[key]
			if !loaded {
				var entry GlobalLockEntry
				if err := store.GetJSONTx(tx, store.BucketGlobalLocks, key, &entry); err != nil && !errors.Is(err, store.ErrNotFound) {
					return nil, err
				}
				owner = entry.XID
				owners[key] = owner
			}
			if owner != waiter.xid {
				if owner != "" {
					edges = append(edges, WaitForEdge{FromXID: waiter.xid, ToXID: owner, LockKey: key, Kind: "holder"})
				}
				older := predecessors[key]
				for index := len(older) - 1; index >= 0; index-- {
					if older[index].xid != waiter.xid {
						edges = append(edges, WaitForEdge{FromXID: waiter.xid, ToXID: older[index].xid, LockKey: key, Kind: "queue"})
						break
					}
				}
			}
			predecessors[key] = append(predecessors[key], waiter)
		}
	}
	sortWaitForEdges(edges)
	return edges, nil
}

func (l *StandaloneLockManager) WaitForGraphSnapshot() ([]WaitForEdge, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrClosed
	}
	var graph []WaitForEdge
	err := l.store.View(func(tx *bolt.Tx) error {
		var err error
		graph, err = l.waitForGraphTx(tx)
		return err
	})
	return graph, err
}

func checkLocksTx(tx *bolt.Tx, xid string, keys []string) error {
	for _, key := range keys {
		var entry GlobalLockEntry
		err := store.GetJSONTx(tx, store.BucketGlobalLocks, key, &entry)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil && entry.XID != xid {
			return fmt.Errorf("%w: %s held by %s", ErrLockConflict, key, entry.XID)
		}
	}
	return nil
}
func acquireLocksTx(tx *bolt.Tx, b *BranchSession) error {
	keys, err := NormalizeLockKeys(b.ResourceID, b.LockKey)
	if err != nil {
		return err
	}
	if err = checkLocksTx(tx, b.XID, keys); err != nil {
		return err
	}
	for _, key := range keys {
		entry := GlobalLockEntry{Key: key, XID: b.XID}
		if err := store.GetJSONTx(tx, store.BucketGlobalLocks, key, &entry); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		exists := false
		for _, id := range entry.BranchIDs {
			if id == b.BranchID {
				exists = true
			}
		}
		if !exists {
			entry.BranchIDs = append(entry.BranchIDs, b.BranchID)
		}
		if err := store.PutJSONTx(tx, store.BucketGlobalLocks, key, &entry); err != nil {
			return err
		}
	}
	return nil
}
func releaseLocksTx(tx *bolt.Tx, b *BranchSession) error {
	keys, err := NormalizeLockKeys(b.ResourceID, b.LockKey)
	if err != nil {
		return err
	}
	bucket := tx.Bucket([]byte(store.BucketGlobalLocks))
	for _, key := range keys {
		var entry GlobalLockEntry
		if err := store.GetJSONTx(tx, store.BucketGlobalLocks, key, &entry); errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		if entry.XID != b.XID {
			return errors.New("global lock owner changed before completion")
		}
		ids := entry.BranchIDs[:0]
		for _, id := range entry.BranchIDs {
			if id != b.BranchID {
				ids = append(ids, id)
			}
		}
		entry.BranchIDs = ids
		if len(ids) == 0 {
			if err := bucket.Delete([]byte(key)); err != nil {
				return err
			}
		} else if err := store.PutJSONTx(tx, store.BucketGlobalLocks, key, &entry); err != nil {
			return err
		}
	}
	return nil
}
func (l *StandaloneLockManager) Lockable(xid, resourceID, lockKey string) (bool, error) {
	keys, err := NormalizeLockKeys(resourceID, lockKey)
	if err != nil {
		return false, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false, ErrClosed
	}
	err = l.store.View(func(tx *bolt.Tx) error { return l.checkTurnTx(tx, xid, keys, nil) })
	if errors.Is(err, ErrLockConflict) {
		return false, nil
	}
	return err == nil, err
}
