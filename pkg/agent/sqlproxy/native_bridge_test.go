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

package sqlproxy

import (
	"context"
	"database/sql"
	"github.com/google/uuid"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	baserm "seata.apache.org/seata-go/v2/pkg/rm"
	"seata.apache.org/seata-go/v2/pkg/util/log"
)

// Native seata-go APIs intentionally use process globals. A fresh child process
// verifies each real driver without changing another test's native managers.
func TestNativeATRealDatabases(t *testing.T) {
	mode := os.Getenv("SEATA_AGENT_NATIVE_AT_CHILD")
	if mode == "" {
		for _, db := range []struct{ mode, env string }{{"mysql", "SEATA_AGENT_TEST_MYSQL_DSN"}, {"postgres", "SEATA_AGENT_TEST_POSTGRES_DSN"}} {
			t.Run(db.mode, func(t *testing.T) {
				if os.Getenv(db.env) == "" {
					t.Skip("real database DSN is not configured")
				}
				cmd := exec.Command(os.Args[0], "-test.run=^TestNativeATRealDatabases$", "-test.v", "-test.timeout=120s")
				cmd.Env = append(os.Environ(), "SEATA_AGENT_NATIVE_AT_CHILD="+db.mode)
				output, err := cmd.CombinedOutput()
				require.NoError(t, err, string(output))
			})
		}
		return
	}
	log.Init()
	ctx := context.Background()
	driver, dsn, native := "mysql", os.Getenv("SEATA_AGENT_TEST_MYSQL_DSN"), "seata-at-mysql"
	if mode == "postgres" {
		driver = "pgx"
		dsn = os.Getenv("SEATA_AGENT_TEST_POSTGRES_DSN")
		native = "seata-at-postgres"
	}
	raw, err := sql.Open(driver, dsn)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec("DROP TABLE IF EXISTS accounts")
	require.NoError(t, err)
	_, err = raw.Exec("DROP TABLE IF EXISTS undo_log")
	require.NoError(t, err)
	if mode == "mysql" {
		schema, readErr := os.ReadFile("../../../testdata/sql/undo_log.sql")
		require.NoError(t, readErr)
		body := string(schema)
		body = body[strings.Index(body, "DROP TABLE"):]
		for _, statement := range strings.Split(body, ";") {
			if strings.TrimSpace(statement) != "" {
				_, err = raw.Exec(statement)
				require.NoError(t, err)
			}
		}
	} else {
		_, err = raw.Exec("CREATE TABLE undo_log(id BIGSERIAL PRIMARY KEY,branch_id BIGINT NOT NULL,xid VARCHAR(100) NOT NULL,context VARCHAR(128) NOT NULL,rollback_info BYTEA NOT NULL,log_status INT NOT NULL,log_created TIMESTAMP NOT NULL,log_modified TIMESTAMP NOT NULL,ext VARCHAR(100),UNIQUE(xid,branch_id))")
		require.NoError(t, err)
	}
	_, err = raw.Exec("CREATE TABLE accounts(id BIGINT PRIMARY KEY,balance BIGINT NOT NULL,note VARCHAR(100))")
	require.NoError(t, err)
	_, err = raw.Exec("INSERT INTO accounts VALUES(1,100,'original')")
	require.NoError(t, err)
	s, err := store.Open(filepath.Join(t.TempDir(), "state.db"), make([]byte, 32))
	require.NoError(t, err)
	defer s.Close()
	engine, err := tc.NewEngine(s, tc.Options{Address: "native-test-" + uuid.NewString(), RecoveryInterval: time.Hour})
	require.NoError(t, err)
	defer engine.Close()
	require.NoError(t, ConfigureNativeATBridge(engine))
	require.NoError(t, ConfigureNativeATBridge(engine))
	e := NewATExecutor(s, engine)
	defer e.Close()
	require.NoError(t, e.RegisterDataSource("db", native, dsn))
	d, err := e.source("db")
	require.NoError(t, err)
	f := &fixture{s, engine, e, d, ctx}
	nativeManager := baserm.GetRmCacheInstance().GetResourceManager(branch.BranchTypeAT)
	handler := func(ctx context.Context, b *tc.BranchSession, commit bool) error {
		if _, parseErr := taxonomy.ParseApplicationData(b.ApplicationData); parseErr == nil {
			r, getErr := s.GetBranchByID(b.XID, b.BranchID)
			if getErr != nil {
				return getErr
			}
			if commit {
				return e.Commit(ctx, r)
			}
			return e.Rollback(ctx, r)
		}
		resource := baserm.BranchResource{Xid: b.XID, BranchId: b.BranchID, ResourceId: b.ResourceID, BranchType: b.BranchType}
		var status branch.BranchStatus
		var nativeErr error
		if commit {
			status, nativeErr = nativeManager.BranchCommit(ctx, resource)
		} else {
			status, nativeErr = nativeManager.BranchRollback(ctx, resource)
		}
		if nativeErr != nil {
			return nativeErr
		}
		expected := branch.BranchStatus(branch.BranchStatusPhasetwoRollbacked)
		if commit {
			expected = branch.BranchStatusPhasetwoCommitted
		}
		require.Equal(t, expected, status)
		return nil
	}
	engine.SetHandler(tc.HandlerFuncs{CommitFunc: func(ctx context.Context, b *tc.BranchSession) error { return handler(ctx, b, true) }, RollbackFunc: func(ctx context.Context, b *tc.BranchSession) error { return handler(ctx, b, false) }})
	xid := f.begin(t)
	updated := f.exec(t, xid, 1, "UPDATE accounts SET balance=80 WHERE id=1")
	_, updateDiff := persistedRowDiff(t, f, xid, updated.BranchId)
	require.Equal(t, "UPDATE", updateDiff.Operation)
	require.Equal(t, []string{"id"}, updateDiff.PrimaryKeys)
	require.Equal(t, &Value{Kind: "int", Text: "100"}, diffColumn(t, updateDiff.Rows[0], "balance").Before)
	require.Equal(t, &Value{Kind: "int", Text: "80"}, diffColumn(t, updateDiff.Rows[0], "balance").After)
	require.Equal(t, int64(80), f.balance(t, 1))
	var n int
	require.NoError(t, raw.QueryRow("SELECT COUNT(*) FROM undo_log").Scan(&n))
	require.Equal(t, 1, n, "native driver must persist its own physical undo")
	inserted := f.exec(t, xid, 2, "INSERT INTO accounts(id,balance,note) VALUES(2,20,'new')")
	_, insertDiff := persistedRowDiff(t, f, xid, inserted.BranchId)
	require.Equal(t, "INSERT", insertDiff.Operation)
	require.False(t, insertDiff.Rows[0].BeforeExists)
	require.Equal(t, &Value{Kind: "int", Text: "20"}, diffColumn(t, insertDiff.Rows[0], "balance").After)
	deleted := f.exec(t, xid, 3, "DELETE FROM accounts WHERE id=1")
	_, deleteDiff := persistedRowDiff(t, f, xid, deleted.BranchId)
	require.Equal(t, "DELETE", deleteDiff.Operation)
	require.True(t, deleteDiff.Rows[0].BeforeExists)
	require.False(t, deleteDiff.Rows[0].AfterExists)
	require.Equal(t, &Value{Kind: "int", Text: "80"}, diffColumn(t, deleteDiff.Rows[0], "balance").Before)
	require.NoError(t, engine.Rollback(ctx, xid))
	require.Equal(t, int64(100), f.balance(t, 1))
	var rowsLeft int
	require.NoError(t, raw.QueryRow("SELECT COUNT(*) FROM accounts").Scan(&rowsLeft))
	require.Equal(t, 1, rowsLeft)
	require.NoError(t, raw.QueryRow("SELECT COUNT(*) FROM undo_log").Scan(&n))
	require.Equal(t, 0, n)
	// Generated-key auditing must stay on the same physical connection as the
	// original native INSERT, including PostgreSQL's connection-local currval.
	_, err = raw.Exec("DROP TABLE IF EXISTS native_audit_generated")
	require.NoError(t, err)
	generatedSchema := "CREATE TABLE native_audit_generated(id BIGINT AUTO_INCREMENT PRIMARY KEY,balance BIGINT,note VARCHAR(100))"
	if mode == "postgres" {
		generatedSchema = "CREATE TABLE native_audit_generated(id BIGSERIAL PRIMARY KEY,balance BIGINT,note VARCHAR(100))"
	}
	_, err = raw.Exec(generatedSchema)
	require.NoError(t, err)
	defer raw.Exec("DROP TABLE IF EXISTS native_audit_generated")
	generatedXID := f.begin(t)
	generated := f.exec(t, generatedXID, 1, "INSERT INTO native_audit_generated(balance,note) VALUES(9007199254740993,NULL)")
	_, generatedDiff := persistedRowDiff(t, f, generatedXID, generated.BranchId)
	require.Equal(t, "INSERT", generatedDiff.Operation)
	require.Len(t, generatedDiff.Rows, 1)
	require.Equal(t, Value{Kind: "int", Text: "1"}, generatedDiff.Rows[0].PrimaryKey["id"])
	require.Equal(t, &Value{Kind: "int", Text: "9007199254740993"}, diffColumn(t, generatedDiff.Rows[0], "balance").After)
	require.Equal(t, &Value{Kind: "null"}, diffColumn(t, generatedDiff.Rows[0], "note").After)
	require.NoError(t, engine.Rollback(ctx, generatedXID))
	require.NoError(t, raw.QueryRow("SELECT COUNT(*) FROM native_audit_generated").Scan(&n))
	require.Equal(t, 0, n)
	xid = f.begin(t)
	f.exec(t, xid, 1, "UPDATE accounts SET balance=70 WHERE id=1")
	require.NoError(t, engine.Commit(ctx, xid))
	require.Equal(t, int64(70), f.balance(t, 1))
	// Native metadata/business statement errors happen before native Commit.
	// An acknowledged rollback of that local transaction proves no external write.
	xid = f.begin(t)
	failedRequest := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: 1, DsnName: "db", SqlStatement: "UPDATE missing_native_table SET balance=0 WHERE id=1"}
	_, err = e.Execute(ctx, failedRequest)
	require.Error(t, err)
	failedRecord, err := s.GetBranch(xid, RequestKey(failedRequest))
	require.NoError(t, err)
	require.Equal(t, taxonomy.StatusTryFailed, failedRecord.Status)
	require.False(t, failedRecord.ForwardAllowed)
	require.Equal(t, int64(70), f.balance(t, 1))
	require.NoError(t, engine.Rollback(ctx, xid))
	other, err := tc.NewEngine(s, tc.Options{RecoveryInterval: time.Hour})
	require.NoError(t, err)
	defer other.Close()
	require.Error(t, ConfigureNativeATBridge(other))
	require.Same(t, nativeManager, baserm.GetRmCacheInstance().GetResourceManager(branch.BranchTypeAT))
}
