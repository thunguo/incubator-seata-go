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

package rewind

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

func newLoopBreakerStore(t testing.TB) (*store.Store, string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	key := bytes.Repeat([]byte{0x3a}, 32)
	s, err := store.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path, key
}

func loopStoreWrites(s *store.Store) int64 {
	stats := s.DB().Stats()
	return stats.TxStats.GetWrite()
}

func loopGlobalStatus(t testing.TB, s *store.Store, xid, status string) {
	t.Helper()
	if err := s.PutJSON(store.BucketGlobalSessions, xid, map[string]string{"xid": xid, "status": status}); err != nil {
		t.Fatal(err)
	}
}

func TestLoopBreakerCanonicalStructuralArguments(t *testing.T) {
	absolute, err := filepath.Abs("./loop-breaker/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	pairs := [][2]string{
		{`{"b":[{"z":false,"a":null}],"a":1}`, `{"a":1.00e0,"b":[{"a":null,"z":false}]}`},
		{`{"amount":123000000000000000000000000000000000000000}`, `{"amount":123e39}`},
		{`{"amount":-0.000}`, `{"amount":0e999999999999999999999999999999}`},
		{`{"amount":0.000012300}`, `{"amount":123e-7}`},
		{`{"path":"./loop-breaker/../loop-breaker/file.txt"}`, fmt.Sprintf(`{"path":%q}`, absolute)},
		{`{"file_paths":["./loop-breaker/file.txt"]}`, fmt.Sprintf(`{"file_paths":[%q]}`, absolute)},
		{`{"command":"  rm   --force\t-- /tmp/cache  "}`, `{"command":"rm --force -- /tmp/cache"}`},
		{`{"cmd":"printf  '%s  %s'   hello   world"}`, `{"cmd":"printf '%s  %s' hello world"}`},
		{"", `{}`},
	}
	for _, pair := range pairs {
		first, err := Fingerprint("session", "tool", pair[0])
		if err != nil {
			t.Fatalf("first %s: %v", pair[0], err)
		}
		second, err := Fingerprint("session", "tool", pair[1])
		if err != nil || first != second {
			t.Fatalf("equivalent actions differ:\n%s\n%s\n%s != %s (%v)", pair[0], pair[1], first, second, err)
		}
	}
}

func TestLoopBreakerNormalizationPreservesDifferentEffects(t *testing.T) {
	pairs := [][2]string{
		{`{"command":"printf 'a  b'"}`, `{"command":"printf 'a b'"}`},
		{`{"command":"printf \"a  b\""}`, `{"command":"printf \"a b\""}`},
		{`{"command":"rm --force /tmp/cache"}`, `{"command":"rm /tmp/cache"}`},
		{`{"command":["printf","a  b"]}`, `{"command":["printf","a b"]}`},
		{`{"command":"echo first\necho second"}`, `{"command":"echo first echo second"}`},
		{`{"command":"echo $(printf 'a  b')"}`, `{"command":"echo $(printf 'a b')"}`},
		{`{"command":"cat <<EOF\na  b\nEOF"}`, `{"command":"cat <<EOF\na b\nEOF"}`},
		{`{"command":"echo a\\ b"}`, `{"command":"echo a b"}`},
		{`{"message":"a/../b"}`, `{"message":"b"}`},
		{`{"path":"https://host/a/../b"}`, `{"path":"https://host/b"}`},
		{`{"items":[1,2]}`, `{"items":[2,1]}`},
		{`{"value":9007199254740993}`, `{"value":9007199254740992}`},
		{`{"value":1}`, `{"value":"1"}`},
	}
	for _, pair := range pairs {
		first, err := Fingerprint("session", "tool", pair[0])
		if err != nil {
			t.Fatal(err)
		}
		second, err := Fingerprint("session", "tool", pair[1])
		if err != nil || first == second {
			t.Fatalf("different effects collapsed: %s / %s (%v)", pair[0], pair[1], err)
		}
	}
	first, _ := Fingerprint("a:b", "c", `{}`)
	second, _ := Fingerprint("a", "b:c", `{}`)
	if first == second {
		t.Fatal("component delimiters allow session/tool identity collision")
	}
}

func TestLoopBreakerRejectsAmbiguousOrUnboundedJSON(t *testing.T) {
	for _, args := range []string{`{"a":1,"a":2}`, `{"nested":{"a":1,"a":2}}`, `{} []`, `{`, `{"amount":NaN}`, strings.Repeat("[", 130) + "0" + strings.Repeat("]", 130), strings.Repeat(" ", (8<<20)+1)} {
		if _, err := Fingerprint("session", "tool", args); err == nil {
			t.Fatalf("invalid or ambiguous args accepted (length=%d)", len(args))
		}
	}
	if _, err := Fingerprint("", "tool", `{}`); err == nil {
		t.Fatal("empty session accepted")
	}
}

func TestLoopBreakerFirstAlertSecondAbortAndRetryIsIdempotent(t *testing.T) {
	s, _, _ := newLoopBreakerStore(t)
	breaker := NewTrajectoryLoopBreaker(s)
	args := `{"command":"rm -- /tmp/protected"}`
	if err := breaker.RecordFailure("session", "failed-xid", "shell", args, "destructive action denied"); err != nil {
		t.Fatal(err)
	}
	loopGlobalStatus(t, s, "failed-xid", "Rollbacked")
	first, err := breaker.Check("session", "retry-xid-1", "step-1", "shell", args)
	if err != nil || !first.Blocked || first.Aborted || first.HitCount != 1 || first.OriginalXID != "failed-xid" || !strings.Contains(first.Reason, "[SEATA_LOOP_BREAKER]") {
		t.Fatalf("incorrect first repeat: %+v %v", first, err)
	}
	if err = breaker.RecordFailure("session", "failed-xid", "shell", args, "changed diagnostic must not reset original failure"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		retry, err := breaker.Check("session", "retry-xid-1", "step-1", "shell", args)
		if err != nil || retry != first {
			t.Fatalf("RPC retry escalated: %+v %v", retry, err)
		}
	}
	second, err := breaker.Check("session", "retry-xid-2", "step-1", "shell", args)
	if err != nil || !second.Blocked || !second.Aborted || second.HitCount != 2 || !strings.Contains(second.Reason, "ABORTED_BY_LOOP_BREAKER") {
		t.Fatalf("incorrect second repeat: %+v %v", second, err)
	}
	if _, err = breaker.Check("session", "retry-xid-1", "step-1", "shell", `{"command":"ls /tmp"}`); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("changed retry accepted: %v", err)
	}
	for _, request := range []struct{ session, tool, args string }{
		{"other-session", "shell", args}, {"session", "other-tool", args}, {"session", "shell", `{"command":"ls /tmp"}`},
	} {
		result, err := breaker.Check(request.session, "other-xid", "step-1", request.tool, request.args)
		if err != nil || result.Blocked {
			t.Fatalf("unrelated action denied: %+v %v", result, err)
		}
	}
}

func TestLoopBreakerActivatesOnlyAfterDurableRollback(t *testing.T) {
	s, _, _ := newLoopBreakerStore(t)
	breaker := NewTrajectoryLoopBreaker(s)
	if err := breaker.RecordFailure("session", "failed-xid", "tool", `{}`, "known tool failure"); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"", "Begin", "Rollbacking", "RollbackRetrying", "DLQExhausted", "Committed"} {
		if status != "" {
			loopGlobalStatus(t, s, "failed-xid", status)
		}
		before := loopStoreWrites(s)
		result, err := breaker.Check("session", "retry-xid", "step-1", "tool", `{}`)
		after := loopStoreWrites(s)
		if err != nil || result.Blocked || after != before {
			t.Fatalf("nonterminal failure (%s) blocked or wrote state: %+v %v writes=%d", status, result, err, after-before)
		}
	}
	loopGlobalStatus(t, s, "failed-xid", "Rollbacked")
	result, err := breaker.Check("session", "retry-xid", "step-1", "tool", `{}`)
	if err != nil || !result.Blocked || result.HitCount != 1 {
		t.Fatalf("background-completed rollback did not activate candidate: %+v %v", result, err)
	}
	self, err := breaker.Check("session", "failed-xid", "original-step", "tool", `{}`)
	if err != nil || self.Blocked {
		t.Fatalf("original failed transaction counted as subsequent attempt: %+v %v", self, err)
	}
}

func TestLoopBreakerReopenRetainsHashesAndDedupWithoutSecretArguments(t *testing.T) {
	s, path, key := newLoopBreakerStore(t)
	breaker := NewTrajectoryLoopBreaker(s)
	secret := "never-persist-this-private-payment-token-098754321"
	args := fmt.Sprintf(`{"token":%q,"order":{"amount":1}}`, secret)
	fingerprint, err := breaker.Fingerprint("session", "payment", args)
	if err != nil {
		t.Fatal(err)
	}
	if err = breaker.RecordFingerprint("session", "failed-xid", "payment", fingerprint, "payment rejected"); err != nil {
		t.Fatal(err)
	}
	loopGlobalStatus(t, s, "failed-xid", "Rollbacked")
	first, err := breaker.Check("session", "retry-xid", "step", "payment", args)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, bucket *bolt.Bucket) error {
			return bucket.ForEach(func(k, v []byte) error {
				if bytes.Contains(k, []byte(secret)) || bytes.Contains(v, []byte(secret)) {
					return fmt.Errorf("plaintext argument leaked into bucket %s", name)
				}
				return nil
			})
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	breaker = NewTrajectoryLoopBreaker(reopened)
	retry, err := breaker.Check("session", "retry-xid", "step", "payment", args)
	if err != nil || retry != first {
		t.Fatalf("restart lost request dedup: %+v %v", retry, err)
	}
	second, err := breaker.Check("session", "retry-xid-2", "step", "payment", args)
	if err != nil || !second.Aborted || second.HitCount != 2 {
		t.Fatalf("restart lost escalation counter: %+v %v", second, err)
	}
	if err = breaker.RecordFingerprint("other-session", "other-xid", "payment", fingerprint, "failure"); err == nil {
		t.Fatal("accepted hash belonging to another session")
	}
	if err = breaker.RecordFingerprint("session", "other-xid", "payment", "not-a-hash", "failure"); err == nil {
		t.Fatal("accepted invalid hash")
	}
}

func TestLoopBreakerConcurrentRetryCountsOnePhysicalRequest(t *testing.T) {
	s, _, _ := newLoopBreakerStore(t)
	breaker := NewTrajectoryLoopBreaker(s)
	if err := breaker.RecordFailure("session", "failed-xid", "tool", `{}`, "known failure"); err != nil {
		t.Fatal(err)
	}
	loopGlobalStatus(t, s, "failed-xid", "Rollbacked")
	results := make([]LoopBreakerResult, 32)
	var group sync.WaitGroup
	for i := range results {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			result, err := breaker.Check("session", "retry-xid", "same-key", "tool", `{}`)
			if err != nil {
				t.Error(err)
			}
			results[index] = result
		}(i)
	}
	group.Wait()
	for _, result := range results {
		if !reflect.DeepEqual(result, results[0]) || result.HitCount != 1 || result.Aborted {
			t.Fatalf("concurrent retransmission escalated: %+v", result)
		}
	}
	result, err := breaker.Check("session", "next-xid", "same-key", "tool", `{}`)
	if err != nil || result.HitCount != 2 || !result.Aborted {
		t.Fatalf("next distinct attempt did not escalate: %+v %v", result, err)
	}
}

func TestLoopBreakerFastPathPerformsNoDurableWrite(t *testing.T) {
	s, _, _ := newLoopBreakerStore(t)
	breaker := NewTrajectoryLoopBreaker(s)
	before := loopStoreWrites(s)
	started := time.Now()
	for i := 0; i < 1000; i++ {
		result, err := breaker.Check("session", "xid", "step", "read_file", `{"path":"/tmp/example","offset":0}`)
		if err != nil || result.Blocked {
			t.Fatalf("fast path failed: %+v %v", result, err)
		}
	}
	if after := loopStoreWrites(s); after != before {
		t.Fatalf("no-history checks incurred durable writes: %d", after-before)
	}
	t.Logf("1000 read-only fingerprint+check operations: %s; %s/op (race instrumentation may be enabled)", time.Since(started), time.Since(started)/1000)
	if info, err := os.Stat(filepath.Dir(s.DB().Path())); err != nil || !info.IsDir() {
		t.Fatal("lost durable store directory")
	}
}

func BenchmarkLoopBreakerFingerprint(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := Fingerprint("session", "read_file", `{"path":"/tmp/example","offset":0}`); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLoopBreakerReadOnlyCheck(b *testing.B) {
	s, _, _ := newLoopBreakerStore(b)
	breaker := NewTrajectoryLoopBreaker(s)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := breaker.Check("session", "xid", "step", "read_file", `{"path":"/tmp/example","offset":0}`); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLoopBreakerDurableBlock(b *testing.B) {
	s, _, _ := newLoopBreakerStore(b)
	breaker := NewTrajectoryLoopBreaker(s)
	if err := breaker.RecordFailure("session", "failed-xid", "tool", `{}`, "known failure"); err != nil {
		b.Fatal(err)
	}
	loopGlobalStatus(b, s, "failed-xid", "Rollbacked")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := breaker.Check("session", fmt.Sprintf("retry-%d", i), "step", "tool", `{}`); err != nil {
			b.Fatal(err)
		}
	}
}
