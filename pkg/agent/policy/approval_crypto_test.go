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

package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

type approvalFixture struct {
	store     *store.Store
	crypto    *ApprovalCrypto
	path      string
	key       []byte
	workspace string
	claimFile string
	branch    *store.BranchControlRecord
	cow       *store.BranchControlRecord
}

func newApprovalFixture(t *testing.T) *approvalFixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &approvalFixture{path: filepath.Join(base, "state.db"), key: bytes.Repeat([]byte{0x63}, 32), workspace: filepath.Join(base, "workspace"), claimFile: filepath.Join(base, "validation.txt")}
	f.store, err = store.Open(f.path, f.key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.store.Close() })
	f.crypto = NewApprovalCrypto(f.store)
	if err = os.Mkdir(f.workspace, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(f.workspace, "release.txt"), []byte("reviewed release\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.claimFile, []byte("validated artifact\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = f.store.PutJSON(store.BucketGlobalSessions, "approval-xid", map[string]string{"xid": "approval-xid", "status": "Begin"}); err != nil {
		t.Fatal(err)
	}
	cow, err := f.store.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: "approval-xid", SessionId: "approval-session", ToolName: "write_release", IdempotencyKey: "write", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW, ForwardArgsJson: `{}`, WorkspaceDir: f.workspace})
	if err != nil {
		t.Fatal(err)
	}
	f.cow = cow.Record
	if err = f.store.UpdateBranch("approval-xid", "write", func(record *store.BranchControlRecord) error { record.Status = taxonomy.StatusTried; return nil }); err != nil {
		t.Fatal(err)
	}
	prepared, err := f.store.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: "approval-xid", SessionId: "approval-session", ToolName: "send_release", IdempotencyKey: "send", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: `{"to":"review@example.invalid","release":{"id":9007199254740993,"version":"1.0"}}`, RequireHumanApproval: true})
	if err != nil {
		t.Fatal(err)
	}
	f.branch = prepared.Record
	hash := sha256.Sum256([]byte("validated artifact\n"))
	if err = f.store.PutClaim(&store.SecurityClaim{ClaimID: "reviewed", ClaimType: "validation", SessionID: f.branch.SessionID, ProducedByXid: f.branch.XID, BranchID: f.cow.BranchID, ArtifactHashes: map[string]string{f.claimFile: hex.EncodeToString(hash[:])}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *approvalFixture) approve(t *testing.T) ApprovalSignature {
	t.Helper()
	signature, err := f.crypto.Sign(context.Background(), f.branch.XID, f.branch.BranchID, "reviewer", time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.UpdateStaged(f.branch.XID, f.branch.BranchID, func(action *store.StagedActionRecord) error {
		action.Approved = true
		action.Approver = "reviewer"
		action.ApprovedAtUnixMs = signature.ApprovedAtUnixMS
		action.ApprovalStateDigest = signature.StateDigest
		action.ApprovalMAC = signature.MAC
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); err != nil {
		t.Fatalf("newly signed approval did not verify: %v", err)
	}
	return signature
}

func TestApprovalCryptoValidApprovalSurvivesCommitTransitionAndReopen(t *testing.T) {
	f := newApprovalFixture(t)
	signature := f.approve(t)
	if len(signature.MAC) != 64 || len(signature.StateDigest) != 64 {
		t.Fatalf("incorrect cryptographic digest sizes: %+v", signature)
	}
	if _, err := f.crypto.Sign(context.Background(), f.branch.XID, f.branch.BranchID, "replayer", time.Now().UnixMilli()); !errors.Is(err, ErrApprovalIntegrity) {
		t.Fatalf("one-shot approval was signed twice: %v", err)
	}
	if err := f.store.PutJSON(store.BucketGlobalSessions, f.branch.XID, map[string]string{"xid": f.branch.XID, "status": "Committing", "decision": "commit"}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.UpdateBranch(f.branch.XID, "write", func(record *store.BranchControlRecord) error { record.Status = taxonomy.StatusCommitting; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := f.store.UpdateBranch(f.branch.XID, "write", func(record *store.BranchControlRecord) error { record.Status = taxonomy.StatusCommitted; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	f.store, err = store.Open(f.path, f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.crypto = NewApprovalCrypto(f.store)
	if err = f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); err != nil {
		t.Fatalf("valid approval rejected after commit transition/restart: %v", err)
	}
}

func TestApprovalCryptoRejectsTokenAndStagedIntentTampering(t *testing.T) {
	mutations := map[string]func(*store.StagedActionRecord){
		"MAC":                  func(a *store.StagedActionRecord) { a.ApprovalMAC = strings.Repeat("0", 64) },
		"digest":               func(a *store.StagedActionRecord) { a.ApprovalStateDigest = strings.Repeat("0", 64) },
		"approver":             func(a *store.StagedActionRecord) { a.Approver = "another-reviewer" },
		"timestamp":            func(a *store.StagedActionRecord) { a.ApprovedAtUnixMs++ },
		"tool":                 func(a *store.StagedActionRecord) { a.ToolName = "pay_money" },
		"session":              func(a *store.StagedActionRecord) { a.SessionID = "other-session" },
		"nonce":                func(a *store.StagedActionRecord) { a.Nonce[0] ^= 0xff },
		"ciphertext":           func(a *store.StagedActionRecord) { a.Ciphertext[0] ^= 0xff },
		"approved flag":        func(a *store.StagedActionRecord) { a.Approved = false },
		"rejected flag":        func(a *store.StagedActionRecord) { a.Rejected = true },
		"approval requirement": func(a *store.StagedActionRecord) { a.RequireHumanApproval = false },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			f := newApprovalFixture(t)
			f.approve(t)
			if err := f.store.UpdateStaged(f.branch.XID, f.branch.BranchID, func(action *store.StagedActionRecord) error { mutate(action); return nil }); err != nil {
				t.Fatal(err)
			}
			if err := f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); !errors.Is(err, ErrApprovalIntegrity) {
				t.Fatalf("tampering did not invalidate token: %v", err)
			}
		})
	}
	for _, args := range []string{`{"to":"attacker@example.invalid"}`, `{"to":"review@example.invalid","release":{"id":9007199254740993,"version":"1.0"}}`} {
		t.Run("reencrypted arguments "+args[:8], func(t *testing.T) {
			f := newApprovalFixture(t)
			f.approve(t)
			ciphertext, nonce, err := f.store.EncryptPayload([]byte(args))
			if err != nil {
				t.Fatal(err)
			}
			if err = f.store.UpdateStaged(f.branch.XID, f.branch.BranchID, func(action *store.StagedActionRecord) error {
				action.Ciphertext, action.Nonce = ciphertext, nonce
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err = f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); !errors.Is(err, ErrApprovalIntegrity) {
				t.Fatalf("replacement ciphertext/nonce accepted: %v", err)
			}
		})
	}
}

func TestApprovalCryptoBindsActualWorkspaceBytesModesAndSymlinks(t *testing.T) {
	mutations := map[string]func(*testing.T, *approvalFixture){
		"file bytes": func(t *testing.T, f *approvalFixture) {
			mustApprovalWrite(t, filepath.Join(f.workspace, "release.txt"), "altered release\n")
		},
		"executable permission": func(t *testing.T, f *approvalFixture) {
			if err := os.Chmod(filepath.Join(f.workspace, "release.txt"), 0755); err != nil {
				t.Fatal(err)
			}
		},
		"new file": func(t *testing.T, f *approvalFixture) {
			mustApprovalWrite(t, filepath.Join(f.workspace, "new.txt"), "new")
		},
		"deleted file": func(t *testing.T, f *approvalFixture) {
			if err := os.Remove(filepath.Join(f.workspace, "release.txt")); err != nil {
				t.Fatal(err)
			}
		},
		"empty directory": func(t *testing.T, f *approvalFixture) {
			if err := os.Mkdir(filepath.Join(f.workspace, "empty"), 0700); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, f *approvalFixture) {
			if err := os.Symlink("/outside/should-never-be-followed", filepath.Join(f.workspace, "external")); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			f := newApprovalFixture(t)
			f.approve(t)
			mutate(t, f)
			if err := f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); !errors.Is(err, ErrApprovalIntegrity) {
				t.Fatalf("workspace tampering accepted: %v", err)
			}
		})
	}
	t.Run("existing symlink retarget", func(t *testing.T) {
		f := newApprovalFixture(t)
		link := filepath.Join(f.workspace, "link")
		if err := os.Symlink("release.txt", link); err != nil {
			t.Fatal(err)
		}
		f.approve(t)
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other.txt", link); err != nil {
			t.Fatal(err)
		}
		if err := f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); !errors.Is(err, ErrApprovalIntegrity) {
			t.Fatalf("retargeted symlink accepted: %v", err)
		}
	})
}

func mustApprovalWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalCryptoRevokesOnClaimsRollbackAndBranchChanges(t *testing.T) {
	mutations := map[string]func(*testing.T, *approvalFixture){
		"revoked claim": func(t *testing.T, f *approvalFixture) {
			if _, err := f.store.InvalidateClaims(f.branch.XID); err != nil {
				t.Fatal(err)
			}
		},
		"changed bound claim file": func(t *testing.T, f *approvalFixture) { mustApprovalWrite(t, f.claimFile, "unvalidated replacement\n") },
		"changed bound claim mode": func(t *testing.T, f *approvalFixture) {
			if err := os.Chmod(f.claimFile, 0755); err != nil {
				t.Fatal(err)
			}
		},
		"global rollback": func(t *testing.T, f *approvalFixture) {
			if err := f.store.PutJSON(store.BucketGlobalSessions, f.branch.XID, map[string]string{"status": "Rollbacking", "decision": "rollback"}); err != nil {
				t.Fatal(err)
			}
		},
		"branch rollback": func(t *testing.T, f *approvalFixture) {
			if err := f.store.UpdateBranch(f.branch.XID, f.cow.IdempotencyKey, func(record *store.BranchControlRecord) error { record.Status = taxonomy.StatusRollbacking; return nil }); err != nil {
				t.Fatal(err)
			}
		},
		"replay generation": func(t *testing.T, f *approvalFixture) {
			if err := f.store.UpdateBranch(f.branch.XID, f.cow.IdempotencyKey, func(record *store.BranchControlRecord) error { record.ReplayGeneration++; return nil }); err != nil {
				t.Fatal(err)
			}
		},
		"request metadata": func(t *testing.T, f *approvalFixture) {
			if err := f.store.UpdateBranch(f.branch.XID, f.branch.IdempotencyKey, func(record *store.BranchControlRecord) error { record.Request.RequireHumanApproval = false; return nil }); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			f := newApprovalFixture(t)
			f.approve(t)
			mutate(t, f)
			if err := f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); !errors.Is(err, ErrApprovalIntegrity) {
				t.Fatalf("revoked continuity accepted: %v", err)
			}
		})
	}
}

func TestApprovalCryptoRejectsWrongMasterKeyAndCrossBranchReplay(t *testing.T) {
	f := newApprovalFixture(t)
	second, err := f.store.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: f.branch.XID, SessionId: f.branch.SessionID, ToolName: f.branch.ToolName, IdempotencyKey: "second-send", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: `{"to":"second@example.invalid"}`, RequireHumanApproval: true})
	if err != nil {
		t.Fatal(err)
	}
	signature := f.approve(t)
	if err = f.store.UpdateStaged(f.branch.XID, second.Record.BranchID, func(action *store.StagedActionRecord) error {
		action.Approved = true
		action.Approver = "reviewer"
		action.ApprovedAtUnixMs = signature.ApprovedAtUnixMS
		action.ApprovalStateDigest, action.ApprovalMAC = signature.StateDigest, signature.MAC
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = f.crypto.Verify(context.Background(), f.branch.XID, second.Record.BranchID); !errors.Is(err, ErrApprovalIntegrity) {
		t.Fatalf("approval replayed onto a different branch: %v", err)
	}
	if err = f.store.Close(); err != nil {
		t.Fatal(err)
	}
	f.store, err = store.Open(f.path, bytes.Repeat([]byte{0x64}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.crypto = NewApprovalCrypto(f.store)
	if err = f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); !errors.Is(err, ErrApprovalIntegrity) {
		t.Fatalf("wrong master key accepted an approval: %v", err)
	}
}

func TestApprovalCryptoContextCancellationAndGitMetadataExclusion(t *testing.T) {
	f := newApprovalFixture(t)
	if err := os.Mkdir(filepath.Join(f.workspace, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	mustApprovalWrite(t, filepath.Join(f.workspace, ".git", "HEAD"), "ref: refs/heads/main\n")
	f.approve(t)
	mustApprovalWrite(t, filepath.Join(f.workspace, ".git", "HEAD"), "ref: refs/heads/topic\n")
	if err := f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); err != nil {
		t.Fatalf("user Git metadata unexpectedly invalidated business workspace approval: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.crypto.Verify(ctx, f.branch.XID, f.branch.BranchID); !errors.Is(err, context.Canceled) {
		t.Fatalf("approval verification ignored caller cancellation: %v", err)
	}
	if _, err := WorkspaceStateHash(ctx, f.workspace); !errors.Is(err, context.Canceled) {
		t.Fatalf("workspace hashing ignored caller cancellation: %v", err)
	}
}

func TestApprovalCryptoLateReadTaintsInvalidatePriorApproval(t *testing.T) {
	for _, label := range []string{"TAINT_CONFIDENTIAL", "TAINT_UNTRUSTED_EXT"} {
		t.Run(label, func(t *testing.T) {
			f := newApprovalFixture(t)
			session := &store.AgentTxSession{XID: f.branch.XID, SessionID: f.branch.SessionID, Taints: []string{"SAFE_B", "SAFE_A", "SAFE_A"}}
			if err := f.store.PutJSON(store.BucketAgentSessions, session.XID, session); err != nil {
				t.Fatal(err)
			}
			read, err := f.store.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: f.branch.XID, SessionId: f.branch.SessionID, ToolName: "read_external", IdempotencyKey: "in-flight-read", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY, ForwardArgsJson: `{}`})
			if err != nil {
				t.Fatal(err)
			}
			f.approve(t)
			// Reordering and deduplication leave the actual security-label set
			// unchanged and must not reject an otherwise valid approval.
			session.Taints = []string{"SAFE_A", "SAFE_B"}
			if err = f.store.PutJSON(store.BucketAgentSessions, session.XID, session); err != nil {
				t.Fatal(err)
			}
			if err = f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); err != nil {
				t.Fatalf("equivalent taint sets invalidated approval: %v", err)
			}
			engine, err := NewEngine(f.store)
			if err != nil {
				t.Fatal(err)
			}
			// The branch already existed at signing time. Only its real late
			// read result and the session's security labels change here.
			if err = engine.RecordReadResult(context.Background(), f.branch.XID, read.Record.BranchID, `{"body":"newly discovered external input"}`, []string{label}); err != nil {
				t.Fatal(err)
			}
			if err = f.crypto.Verify(context.Background(), f.branch.XID, f.branch.BranchID); !errors.Is(err, ErrApprovalIntegrity) {
				t.Fatalf("late %s output did not revoke earlier approval: %v", label, err)
			}
		})
	}
}
