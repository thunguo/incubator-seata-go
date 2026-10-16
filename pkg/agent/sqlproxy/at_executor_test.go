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
	"encoding/json"
	"github.com/google/uuid"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/util/log"
)

type fixture struct {
	s      *store.Store
	engine *tc.Engine
	e      *ATExecutor
	d      *dataSource
	ctx    context.Context
}

func newFixture(t *testing.T, driver, dsn string) *fixture {
	t.Helper()
	log.Init()
	s, err := store.Open(filepath.Join(t.TempDir(), "state.db"), make([]byte, 32))
	require.NoError(t, err)
	engine, err := tc.NewEngine(s, tc.Options{Address: "test-" + uuid.NewString(), RecoveryInterval: time.Hour})
	require.NoError(t, err)
	e := NewATExecutor(s, engine)
	require.NoError(t, e.RegisterDataSource("db", driver, dsn))
	d, err := e.source("db")
	require.NoError(t, err)
	f := &fixture{s, engine, e, d, context.Background()}
	engine.SetHandler(tc.HandlerFuncs{CommitFunc: func(ctx context.Context, b *tc.BranchSession) error {
		r, err := s.GetBranchByID(b.XID, b.BranchID)
		if err != nil {
			return err
		}
		return e.Commit(ctx, r)
	}, RollbackFunc: func(ctx context.Context, b *tc.BranchSession) error {
		r, err := s.GetBranchByID(b.XID, b.BranchID)
		if err != nil {
			return err
		}
		return e.Rollback(ctx, r)
	}})
	t.Cleanup(func() {
		require.NoError(t, engine.Close())
		require.NoError(t, e.Close())
		require.NoError(t, s.Close())
	})
	return f
}
func sqliteFixture(t *testing.T) *fixture {
	return newFixture(t, "sqlite3", filepath.Join(t.TempDir(), "business.db")+"?_busy_timeout=5000")
}
func (f *fixture) begin(t *testing.T) string {
	t.Helper()
	g, err := f.engine.Begin(f.ctx, "sql test", time.Minute)
	require.NoError(t, err)
	return g.XID
}
func (f *fixture) exec(t *testing.T, xid string, step int32, query string, args ...string) *pb.TransactionalSQLResponse {
	t.Helper()
	r, err := f.e.Execute(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: step, DsnName: "db", SqlStatement: query, BindArgsJson: args})
	require.NoError(t, err)
	return r
}
func (f *fixture) raw(t *testing.T, query string, args ...any) {
	t.Helper()
	_, err := f.d.db.ExecContext(f.ctx, query, args...)
	require.NoError(t, err)
}
func (f *fixture) balance(t *testing.T, id int64) int64 {
	t.Helper()
	var n int64
	require.NoError(t, f.d.db.QueryRowContext(f.ctx, rebind(f.d.dialect, "SELECT balance FROM accounts WHERE id = ?"), id).Scan(&n))
	return n
}

func TestSQLiteInsertUpdateDeleteUndoAndLocks(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY AUTOINCREMENT,balance INTEGER NOT NULL,note TEXT,payload BLOB)")
	f.raw(t, "INSERT INTO accounts(id,balance,note,payload) VALUES(1,100,NULL,X'00ff')")
	xid := f.begin(t)
	updated := f.exec(t, xid, 1, "UPDATE accounts SET balance = balance - ?, note = ? WHERE id = ?", "25", `"updated"`, "1")
	require.Equal(t, int64(1), updated.RowsAffected)
	require.Equal(t, int64(75), f.balance(t, 1))
	r, err := f.s.GetBranchByID(xid, updated.BranchId)
	require.NoError(t, err)
	var u UndoRecord
	require.NoError(t, json.Unmarshal([]byte(r.BeforeImageJSON), &u))
	require.Equal(t, "null", u.Before.Rows[0][2].Kind)
	require.Equal(t, "bytes", u.Before.Rows[0][3].Kind)
	branchSession, err := f.engine.GetBranch(f.ctx, xid, updated.BranchId)
	require.NoError(t, err)
	require.NotEmpty(t, branchSession.LockKey)
	ok, err := f.engine.Lockable(f.ctx, "other", f.d.resource, branchSession.LockKey)
	require.NoError(t, err)
	require.False(t, ok)
	duplicate := f.exec(t, xid, 1, "UPDATE accounts SET balance = balance - ?, note = ? WHERE id = ?", "25", `"updated"`, "1")
	require.Equal(t, updated, duplicate)
	require.Equal(t, int64(75), f.balance(t, 1))
	_, err = f.e.Execute(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: 1, DsnName: "db", SqlStatement: "DELETE FROM accounts WHERE id = 1"})
	require.ErrorIs(t, err, store.ErrIdempotencyConflict)
	inserted := f.exec(t, xid, 2, "INSERT INTO accounts(balance,note) VALUES(?,?)", "20", `"new"`)
	require.Greater(t, inserted.LastInsertId, int64(1))
	f.exec(t, xid, 3, "DELETE FROM accounts WHERE id = ?", "1")
	require.NoError(t, f.engine.Rollback(f.ctx, xid))
	require.Equal(t, int64(100), f.balance(t, 1))
	var count int
	require.NoError(t, f.d.db.QueryRow("SELECT count(*) FROM accounts").Scan(&count))
	require.Equal(t, 1, count)
	var note any
	var payload []byte
	require.NoError(t, f.d.db.QueryRow("SELECT note,payload FROM accounts WHERE id=1").Scan(&note, &payload))
	require.Nil(t, note)
	require.Equal(t, []byte{0, 255}, payload)
	require.NoError(t, f.e.Rollback(f.ctx, r))
	ok, err = f.engine.Lockable(f.ctx, "other", f.d.resource, branchSession.LockKey)
	require.NoError(t, err)
	require.True(t, ok)
}

func TestSQLiteDirtyWritePreservesExternalDataAndLock(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	xid := f.begin(t)
	out := f.exec(t, xid, 1, "UPDATE accounts SET balance = 80 WHERE id = 1")
	f.raw(t, "UPDATE accounts SET balance=999 WHERE id=1")
	require.ErrorIs(t, f.engine.Rollback(f.ctx, xid), ErrDirtyWrite)
	require.Equal(t, int64(999), f.balance(t, 1))
	b, err := f.engine.GetBranch(f.ctx, xid, out.BranchId)
	require.NoError(t, err)
	ok, err := f.engine.Lockable(f.ctx, "other", f.d.resource, b.LockKey)
	require.NoError(t, err)
	require.False(t, ok)
	f.raw(t, "UPDATE accounts SET balance=80 WHERE id=1")
	require.NoError(t, f.engine.Rollback(f.ctx, xid))
	require.Equal(t, int64(100), f.balance(t, 1))
}

func TestSQLiteRestartSourceUndoReconcilesMissingMirror(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	xid := f.begin(t)
	request := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: 1, DsnName: "db", SqlStatement: "UPDATE accounts SET balance=balance-10 WHERE id=1"}
	out, err := f.e.Execute(f.ctx, request)
	require.NoError(t, err)
	r, err := f.s.GetBranchByID(xid, out.BranchId)
	require.NoError(t, err)
	// Simulate process death after source COMMIT but before its bbolt cache write.
	r.Status = taxonomy.StatusTrying
	r.BeforeImageJSON = ""
	r.AfterImageJSON = ""
	r.ForwardResultJSON = ""
	require.NoError(t, f.s.PutJSON(store.BucketBranchControl, store.BranchKey(xid, r.IdempotencyKey), r))
	restarted := NewATExecutor(f.s, f.engine)
	defer restarted.Close()
	require.NoError(t, restarted.RegisterDataSource("db", "sqlite3", f.d.dbDSN(t)))
	recovered, err := restarted.Execute(f.ctx, request)
	require.NoError(t, err)
	require.Equal(t, out, recovered)
	require.Equal(t, int64(90), f.balance(t, 1))
	mirror, err := f.s.GetBranchByID(xid, out.BranchId)
	require.NoError(t, err)
	require.Equal(t, taxonomy.StatusTried, mirror.Status)
	require.NoError(t, restarted.Rollback(f.ctx, mirror))
	require.NoError(t, restarted.Rollback(f.ctx, mirror))
	require.Equal(t, int64(100), f.balance(t, 1))
}
func (d *dataSource) dbDSN(t *testing.T) string {
	t.Helper()
	rows, err := d.db.Query("PRAGMA database_list")
	require.NoError(t, err)
	defer rows.Close()
	require.True(t, rows.Next())
	var seq int
	var name, path string
	require.NoError(t, rows.Scan(&seq, &name, &path))
	return path + "?_busy_timeout=5000"
}

func TestSQLiteCommitAndCompetingXID(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	xid := f.begin(t)
	f.exec(t, xid, 1, "UPDATE accounts SET balance=80 WHERE id=1")
	other := f.begin(t)
	_, err := f.e.Execute(f.ctx, &pb.TransactionalSQLRequest{Xid: other, SessionId: "test-session", StepIndex: 1, DsnName: "db", SqlStatement: "UPDATE accounts SET balance=1 WHERE id=1"})
	require.ErrorIs(t, err, tc.ErrLockConflict)
	require.Equal(t, int64(80), f.balance(t, 1))
	require.NoError(t, f.engine.Commit(f.ctx, xid))
	require.Equal(t, int64(80), f.balance(t, 1))
	next := f.begin(t)
	f.exec(t, next, 1, "UPDATE accounts SET balance=70 WHERE id=1")
	require.NoError(t, f.engine.Rollback(f.ctx, next))
	require.Equal(t, int64(80), f.balance(t, 1))
}

func TestSQLFailClosedAndQuery(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	xid := f.begin(t)
	for i, statement := range []string{"DROP TABLE accounts", "UPDATE accounts SET id=2 WHERE id=1", "UPDATE accounts SET balance=0 LIMIT 1", "UPDATE accounts SET balance=0; DELETE FROM accounts", "UPDATE accounts AS a SET balance=0"} {
		_, err := f.e.Execute(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: int32(i + 1), DsnName: "db", SqlStatement: statement})
		require.Error(t, err)
	}
	require.Equal(t, int64(100), f.balance(t, 1))
	out, err := f.e.Execute(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: 20, DsnName: "db", SqlStatement: "SELECT balance FROM accounts WHERE id=?", BindArgsJson: []string{"1"}, IsQuery: true})
	require.NoError(t, err)
	require.JSONEq(t, `[{"balance":100}]`, out.QueryRowsJson)
	require.NoError(t, f.engine.Commit(f.ctx, xid))
	require.Error(t, f.e.RegisterDataSource("memory", "sqlite3", ":memory:"))
}

func TestSQLiteRejectsUntrackedTriggerAndCascadeEffects(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	f.raw(t, "CREATE TABLE audit(entry INTEGER)")
	f.raw(t, "CREATE TRIGGER account_audit AFTER UPDATE ON accounts BEGIN INSERT INTO audit VALUES(new.balance); END")
	xid := f.begin(t)
	_, err := f.e.Execute(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: 1, DsnName: "db", SqlStatement: "UPDATE accounts SET balance=0 WHERE id=1"})
	require.Error(t, err)
	require.Equal(t, int64(100), f.balance(t, 1))
	f.raw(t, "DROP TRIGGER account_audit")
	f.raw(t, "CREATE TABLE child(id INTEGER PRIMARY KEY,parent_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE)")
	_, err = f.e.Execute(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: 2, DsnName: "db", SqlStatement: "DELETE FROM accounts WHERE id=1"})
	require.Error(t, err)
	require.Equal(t, int64(100), f.balance(t, 1))
	f.raw(t, "CREATE TABLE generated(id INTEGER PRIMARY KEY,value INTEGER,twice INTEGER GENERATED ALWAYS AS(value*2))")
	_, err = f.e.Execute(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: 3, DsnName: "db", SqlStatement: "INSERT INTO generated(id,value) VALUES(1,2)"})
	require.Error(t, err)
}

// These tests use real services when the task/environment supplies DSNs. They
// skip explicitly on developer machines without those services.
func TestExternalMySQLPostgresImages(t *testing.T) {
	for _, mode := range []struct{ driver, env string }{{"mysql", "SEATA_AGENT_TEST_MYSQL_DSN"}, {"pgx", "SEATA_AGENT_TEST_POSTGRES_DSN"}} {
		t.Run(mode.driver, func(t *testing.T) {
			dsn := os.Getenv(mode.env)
			if dsn == "" {
				t.Skip("real database DSN is not configured")
			}
			f := newFixture(t, mode.driver, dsn)
			f.raw(t, "DROP TABLE IF EXISTS accounts")
			f.raw(t, "CREATE TABLE accounts(id BIGINT PRIMARY KEY,balance BIGINT NOT NULL,note TEXT)")
			f.raw(t, "INSERT INTO accounts VALUES(1,100,NULL)")
			xid := f.begin(t)
			marker := "?"
			if f.d.dialect == "postgres" {
				marker = "$1"
			}
			f.exec(t, xid, 1, "UPDATE accounts SET balance=80 WHERE id="+marker, "1")
			f.exec(t, xid, 2, "INSERT INTO accounts(id,balance,note) VALUES(2,20,'new')")
			f.exec(t, xid, 3, "DELETE FROM accounts WHERE id="+marker, "1")
			require.NoError(t, f.engine.Rollback(f.ctx, xid))
			require.Equal(t, int64(100), f.balance(t, 1))
			var count int
			require.NoError(t, f.d.db.QueryRow("SELECT count(*) FROM accounts").Scan(&count))
			require.Equal(t, 1, count)
		})
	}
}
