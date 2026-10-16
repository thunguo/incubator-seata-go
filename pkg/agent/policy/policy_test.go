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

package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func TestNamespacedShellToolsCannotBypassDestructivePolicy(t *testing.T) {
	engine, _, _ := testEngine(t)
	for _, name := range []string{"exec_shell", "filesystem__exec_shell", "mcp.tools.exec_shell", "remote:EXEC_SHELL", "terminal__run-command"} {
		t.Run(name, func(t *testing.T) {
			request := &pb.ToolPreExecuteRequest{ToolName: name, Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: `{"command":"rm -rf /"}`, RequireHumanApproval: true}
			if err := engine.CheckTool(context.Background(), request, nil, true); !errors.Is(err, ErrPolicyViolation) {
				t.Fatalf("approved namespaced destructive shell was allowed: %v", err)
			}
			if request.ToolName != name {
				t.Fatal("policy changed callback identity")
			}
			request.ForwardArgsJson = `{"command":"printf safe"}`
			if err := engine.CheckTool(context.Background(), request, nil, true); err != nil {
				t.Fatalf("safe command unexpectedly blocked: %v", err)
			}
		})
	}
}

func testEngine(t *testing.T) (*Engine, *store.Store, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(filepath.Join(dir, "state.db"), testKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	engine, err := NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	return engine, s, dir
}

func putProducer(t *testing.T, s *store.Store, xid, session string, branchID int64, level taxonomy.SideEffectLevel) {
	t.Helper()
	if err := s.PutSession(&store.AgentTxSession{XID: xid, SessionID: session}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutJSON(store.BucketGlobalSessions, xid, &producingTransaction{Status: "Begin"}); err != nil {
		t.Fatal(err)
	}
	branch := &store.BranchControlRecord{XID: xid, SessionID: session, BranchID: branchID, IdempotencyKey: fmt.Sprint(branchID), Level: level, Status: taxonomy.StatusTried}
	if err := s.PutJSON(store.BucketBranchControl, store.BranchKey(xid, branch.IdempotencyKey), branch); err != nil {
		t.Fatal(err)
	}
}

func claimRequest(xid, session, id, path string, branchID int64) *pb.RegisterClaimRequest {
	return &pb.RegisterClaimRequest{Xid: xid, SessionId: session, BranchId: branchID, ClaimId: id, ClaimType: "static_scan", BoundFilePaths: []string{path}}
}

func TestEmbeddedOPADestructiveCommands(t *testing.T) {
	engine, _, _ := testEngine(t)
	for _, command := range []string{"rm -rf /", "sudo /bin/rm -fr /tmp/data", "rm -r -f /", "rm --recursive --force -- '/etc'", "mkfs.ext4 /dev/sda", "DD if=/dev/zero of=/dev/sda", "chmod -R 777 /", ":(){ :|:& };:", ": () { : | : & } ; :"} {
		t.Run(command, func(t *testing.T) {
			args, err := json.Marshal(map[string]any{"command": command})
			if err != nil {
				t.Fatal(err)
			}
			req := &pb.ToolPreExecuteRequest{ToolName: "exec_shell", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW, ForwardArgsJson: string(args)}
			if err := engine.CheckTool(context.Background(), req, nil, true); !errors.Is(err, ErrPolicyViolation) || !strings.Contains(err.Error(), "Destructive") {
				t.Fatalf("destructive command passed OPA: %v", err)
			}
		})
	}
	for _, command := range []string{"go test ./...", "cat README.md", "git diff --stat"} {
		args, _ := json.Marshal(map[string]string{"command": command})
		if err := engine.CheckTool(context.Background(), &pb.ToolPreExecuteRequest{ToolName: "exec_shell", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW, ForwardArgsJson: string(args)}, nil, false); err != nil {
			t.Fatalf("safe command %q denied: %v", command, err)
		}
	}
}

func TestEmbeddedOPATaintExfiltrationAndApproval(t *testing.T) {
	engine, _, _ := testEngine(t)
	request := &pb.ToolPreExecuteRequest{ToolName: "send_email", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: `{"to":"external@example.com"}`}
	if err := engine.CheckTool(context.Background(), request, []string{"PUBLIC", "CONFIDENTIAL_DATA"}, false); !errors.Is(err, ErrPolicyViolation) || !strings.Contains(err.Error(), "Taint Exfiltration") {
		t.Fatalf("confidential external action allowed: %v", err)
	}
	if err := engine.CheckTool(context.Background(), request, []string{"CONFIDENTIAL_DATA"}, true); err != nil {
		t.Fatal(err)
	}
	if err := engine.CheckTool(context.Background(), request, []string{"PUBLIC"}, false); err != nil {
		t.Fatal(err)
	}
	request.TaintTags = []string{"CONFIDENTIAL_DATA"}
	if err := engine.CheckTool(context.Background(), request, nil, false); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("explicit input taint ignored: %v", err)
	}
	request.Level = pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY
	if err := engine.CheckTool(context.Background(), request, []string{"CONFIDENTIAL_DATA"}, false); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyRejectsMalformedInputAndCancellation(t *testing.T) {
	engine, _, _ := testEngine(t)
	if _, err := NewEngine(nil); err == nil {
		t.Fatal("accepted nil store")
	}
	for _, request := range []*pb.ToolPreExecuteRequest{nil, {}, {ToolName: "lookup", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY, ForwardArgsJson: "[1]"}, {ToolName: "exec_shell", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY, ForwardArgsJson: `{"command":123}`}} {
		if err := engine.CheckTool(context.Background(), request, nil, false); err == nil {
			t.Fatal("accepted malformed request")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := engine.CheckTool(ctx, nil, nil, false); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(ctx, "s"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := engine.RegisterClaim(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := engine.RecordReadResult(ctx, "x", 1, `{}`, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestReadResultFingerprintAndTaintsAreAtomic(t *testing.T) {
	engine, s, _ := testEngine(t)
	putProducer(t, s, "x", "s", 1, taxonomy.L0ReadOnly)
	result := `{"customer":"confidential"}`
	if err := engine.RecordReadResult(context.Background(), "x", 1, result, []string{"CONFIDENTIAL_DATA", "", "CONFIDENTIAL_DATA"}); err != nil {
		t.Fatal(err)
	}
	artifact, err := engine.GetReadArtifact("x", 1)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(result))
	if artifact.SHA256 != hex.EncodeToString(sum[:]) || artifact.SessionID != "s" || len(artifact.Taints) != 1 {
		t.Fatalf("bad read artifact: %+v", artifact)
	}
	session, err := s.GetSession("x")
	if err != nil || len(session.Taints) != 1 || session.Taints[0] != "CONFIDENTIAL_DATA" {
		t.Fatalf("read taints not durable: %+v, %v", session, err)
	}
	if err := engine.RecordReadResult(context.Background(), "x", 1, result, []string{"CONFIDENTIAL_DATA"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordReadResult(context.Background(), "x", 1, `{}`, []string{"OTHER"}); err == nil {
		t.Fatal("overwrote immutable read artifact")
	}
	session, _ = s.GetSession("x")
	if len(session.Taints) != 1 {
		t.Fatalf("failed read update partially stored taints: %+v", session)
	}
	if err := s.PutJSON(store.BucketGlobalSessions, "x", &producingTransaction{Status: "Rollbacking", Decision: "rollback"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordReadResult(context.Background(), "x", 1, result, []string{"OTHER"}); err == nil {
		t.Fatal("recorded read after rollback")
	}
	session, _ = s.GetSession("x")
	if len(session.Taints) != 1 {
		t.Fatalf("rollback rejection stored taints: %+v", session)
	}
}

func TestReadTaintConcurrentUnion(t *testing.T) {
	engine, s, _ := testEngine(t)
	putProducer(t, s, "x", "s", 1, taxonomy.L0ReadOnly)
	const count = 12
	for id := int64(2); id <= count; id++ {
		b := &store.BranchControlRecord{XID: "x", SessionID: "s", BranchID: id, IdempotencyKey: fmt.Sprint(id), Level: taxonomy.L0ReadOnly, Status: taxonomy.StatusTried}
		if err := s.PutJSON(store.BucketBranchControl, store.BranchKey("x", b.IdempotencyKey), b); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for id := int64(1); id <= count; id++ {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			errs <- engine.RecordReadResult(context.Background(), "x", id, `{}`, []string{fmt.Sprint(id)})
		}(id)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	session, err := s.GetSession("x")
	if err != nil || len(session.Taints) != count {
		t.Fatalf("lost read taints: %+v, %v", session, err)
	}
}

func TestClaimSHA256AndFileTOCTOU(t *testing.T) {
	engine, s, dir := testEngine(t)
	putProducer(t, s, "x", "s", 1, taxonomy.L0ReadOnly)
	file := filepath.Join(dir, "config.txt")
	original := "safe configuration"
	if err := os.WriteFile(file, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	response, err := engine.RegisterClaim(context.Background(), claimRequest("x", "s", "scan", file, 1))
	if err != nil || !response.Registered {
		t.Fatalf("claim failed: %+v, %v", response, err)
	}
	sum := sha256.Sum256([]byte(original))
	if response.CapturedArtifactHashes[file] != hex.EncodeToString(sum[:]) {
		t.Fatal(response.CapturedArtifactHashes)
	}
	if err := engine.ValidateCommit(context.Background(), "s"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.RegisterClaim(context.Background(), claimRequest("x", "s", "scan", file, 1)); !errors.Is(err, store.ErrClaimExists) {
		t.Fatalf("reused claim ID: %v", err)
	}
	info, _ := os.Stat(file)
	if err := os.WriteFile(file, []byte("evil configuration"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(file, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "s"); !errors.Is(err, ErrContinuityViolation) || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("tampering bypassed binding: %v", err)
	}
	if err := os.WriteFile(file, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "s"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "s"); !errors.Is(err, ErrContinuityViolation) {
		t.Fatalf("deleted file accepted: %v", err)
	}
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "s"); !errors.Is(err, ErrContinuityViolation) {
		t.Fatalf("symlink replacement accepted: %v", err)
	}
	if _, err := engine.RegisterClaim(context.Background(), claimRequest("x", "s", "link", file, 1)); err == nil {
		t.Fatal("registered symlink")
	}
	if _, err := engine.RegisterClaim(context.Background(), claimRequest("x", "s", "directory", dir, 1)); err == nil {
		t.Fatal("registered directory")
	}
	linkDir := filepath.Join(dir, "linked")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.RegisterClaim(context.Background(), claimRequest("x", "s", "linked-parent", filepath.Join(linkDir, "target.txt"), 1)); err == nil {
		t.Fatal("registered through a symlink parent")
	}
}

func TestClaimCrossTransactionSessionAndRollbackRevocation(t *testing.T) {
	engine, s, dir := testEngine(t)
	file := filepath.Join(dir, "config")
	if err := os.WriteFile(file, []byte("verified"), 0600); err != nil {
		t.Fatal(err)
	}
	putProducer(t, s, "first", "agent-session", 1, taxonomy.L0ReadOnly)
	putProducer(t, s, "second", "agent-session", 2, taxonomy.L0ReadOnly)
	for _, pair := range []struct {
		xid, id string
		branch  int64
	}{{"first", "old-scan", 1}, {"second", "new-scan", 2}} {
		if _, err := engine.RegisterClaim(context.Background(), claimRequest(pair.xid, "agent-session", pair.id, file, pair.branch)); err != nil {
			t.Fatal(err)
		}
	}
	if err := engine.ValidateCommit(context.Background(), "agent-session"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutJSON(store.BucketGlobalSessions, "first", &producingTransaction{Status: "RollbackRetrying", Decision: "rollback"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "agent-session"); !errors.Is(err, ErrContinuityViolation) {
		t.Fatalf("rollback claim remained active: %v", err)
	}
	claims, err := s.ListClaims("agent-session")
	if err != nil {
		t.Fatal(err)
	}
	for _, claim := range claims {
		if claim.Invalidated != (claim.ClaimID == "old-scan") {
			t.Fatalf("wrong revocation: %+v", claim)
		}
	}
	if err := engine.ValidateCommit(context.Background(), "agent-session"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "different-session"); err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "agent-session"); !errors.Is(err, ErrContinuityViolation) {
		t.Fatalf("prior active claim ignored: %v", err)
	}
	ids, err := engine.Invalidate("second")
	if err != nil || len(ids) != 1 || ids[0] != "new-scan" {
		t.Fatalf("bad explicit revocation: %v %v", ids, err)
	}
	if err := engine.ValidateCommit(context.Background(), "agent-session"); err != nil {
		t.Fatal(err)
	}
}

func TestClaimProducerIdentityAndMissingState(t *testing.T) {
	engine, s, dir := testEngine(t)
	putProducer(t, s, "x", "s", 1, taxonomy.L0ReadOnly)
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, req := range []*pb.RegisterClaimRequest{nil, claimRequest("x", "wrong", "scan", file, 1), claimRequest("x", "s", "scan", file, 999), claimRequest("missing", "s", "scan", file, 1)} {
		if _, err := engine.RegisterClaim(context.Background(), req); err == nil {
			t.Fatal("issued claim without matching producer identity")
		}
	}
	if err := s.UpdateBranch("x", "1", func(b *store.BranchControlRecord) error { b.Status = taxonomy.StatusRollbacking; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.RegisterClaim(context.Background(), claimRequest("x", "s", "scan", file, 1)); err == nil {
		t.Fatal("rollback branch issued a claim")
	}
	if err := s.PutClaim(&store.SecurityClaim{ClaimID: "orphan", SessionID: "s", ProducedByXid: "missing", ArtifactHashes: map[string]string{file: "hash"}}); err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "s"); !errors.Is(err, ErrContinuityViolation) {
		t.Fatalf("orphan producer accepted: %v", err)
	}
}

func TestPolicyEvidenceSurvivesReopen(t *testing.T) {
	engine, s, dir := testEngine(t)
	putProducer(t, s, "x", "s", 1, taxonomy.L0ReadOnly)
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.RegisterClaim(context.Background(), claimRequest("x", "s", "scan", file, 1)); err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordReadResult(context.Background(), "x", 1, `{}`, []string{"CONFIDENTIAL_DATA"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(filepath.Join(dir, "state.db"), testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	engine, err = NewEngine(reopened)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "s"); err != nil {
		t.Fatal(err)
	}
	artifact, err := engine.GetReadArtifact("x", 1)
	if err != nil || len(artifact.Taints) != 1 {
		t.Fatalf("lost durable read evidence: %+v %v", artifact, err)
	}
	if _, err := engine.Invalidate("x"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := engine.ValidateCommit(context.Background(), "s"); err != nil {
		t.Fatalf("revoked claim still active: %v", err)
	}
}
