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
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

func TestSQLPreCommitFailuresAreAuthoritativelyClean(t *testing.T) {
	for _, test := range []struct {
		name, source, statement string
		isQuery                 bool
	}{
		{name: "unconfigured source", source: "missing", statement: "UPDATE accounts SET balance=0 WHERE id=1"},
		{name: "malformed SQL", source: "db", statement: "UPDATE accounts SET WHERE"},
		{name: "missing table", source: "db", statement: "UPDATE missing SET balance=0 WHERE id=1"},
		{name: "constraint failure", source: "db", statement: "INSERT INTO accounts(id,balance) VALUES(1,0)"},
		{name: "missing query table", source: "db", statement: "SELECT balance FROM missing", isQuery: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := sqliteFixture(t)
			f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER NOT NULL)")
			f.raw(t, "INSERT INTO accounts VALUES(1,100)")
			xid := f.begin(t)
			req := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", DsnName: test.source, StepIndex: 1, SqlStatement: test.statement, IsQuery: test.isQuery}
			_, err := f.e.Execute(f.ctx, req)
			require.Error(t, err)
			record, err := f.s.GetBranch(xid, RequestKey(req))
			require.NoError(t, err)
			require.Equal(t, taxonomy.StatusTryFailed, record.Status)
			require.False(t, record.ForwardAllowed, "a proven local rollback must allow clean global rollback")
			require.NotEmpty(t, record.ErrorMessage)
			require.Equal(t, int64(100), f.balance(t, 1))
			_, err = f.engine.GetBranch(f.ctx, xid, record.BranchID)
			require.ErrorIs(t, err, tc.ErrNotFound)
			require.NoError(t, f.engine.Rollback(f.ctx, xid))
		})
	}
}

func TestSQLFailedUndoInsertRollsBackBusinessWriteAfterRegistration(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	// Reject only the source marker, after the business UPDATE and TC registration.
	f.raw(t, "CREATE TRIGGER reject_agent_undo BEFORE INSERT ON seata_agent_undo_log BEGIN SELECT RAISE(ABORT,'undo unavailable'); END")
	xid := f.begin(t)
	req := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", DsnName: "db", StepIndex: 1, SqlStatement: "UPDATE accounts SET balance=50 WHERE id=1"}
	_, err := f.e.Execute(f.ctx, req)
	require.ErrorContains(t, err, "undo unavailable")
	record, err := f.s.GetBranch(xid, RequestKey(req))
	require.NoError(t, err)
	require.Equal(t, taxonomy.StatusTryFailed, record.Status)
	require.False(t, record.ForwardAllowed)
	require.Equal(t, int64(100), f.balance(t, 1))
	_, err = f.engine.GetBranch(f.ctx, xid, record.BranchID)
	require.NoError(t, err, "the local rollback proof remains valid even after TC registration")
	_, err = loadUndo(f.ctx, f.d.control, f.d, record)
	require.ErrorIs(t, err, sql.ErrNoRows)
	require.NoError(t, f.engine.Rollback(f.ctx, xid))
}

func setCommitHook(t *testing.T, f *fixture, hook func() int) {
	t.Helper()
	conn, err := f.d.db.Conn(f.ctx)
	require.NoError(t, err)
	require.NoError(t, conn.Raw(func(raw any) error {
		raw.(*sqlite3.SQLiteConn).RegisterCommitHook(hook)
		return nil
	}))
	require.NoError(t, conn.Close())
}

func TestSQLCommitAttemptFailureRemainsAmbiguous(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	xid := f.begin(t)
	var attempted atomic.Bool
	setCommitHook(t, f, func() int { attempted.Store(true); return 1 })
	req := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", DsnName: "db", StepIndex: 1, SqlStatement: "UPDATE accounts SET balance=50 WHERE id=1"}
	_, err := f.e.Execute(f.ctx, req)
	require.ErrorContains(t, err, "commit outcome may be uncertain")
	require.True(t, attempted.Load())
	record, err := f.s.GetBranch(xid, RequestKey(req))
	require.NoError(t, err)
	require.True(t, record.ForwardAllowed, "Commit errors must never be reported as proven clean")
	require.Equal(t, taxonomy.StatusTrying, record.Status)
	setCommitHook(t, f, nil)
	require.Equal(t, int64(100), f.balance(t, 1))
}

func TestSQLPhysicalCommitSurvivesUnavailableMirrorAndReconciles(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	xid := f.begin(t)
	statePath := f.s.DB().Path()
	var closed atomic.Bool
	setCommitHook(t, f, func() int {
		if closed.CompareAndSwap(false, true) {
			// A real persistence outage precisely after source work, before mirror.
			if err := f.s.Close(); err != nil {
				panic(err)
			}
		}
		return 0
	})
	req := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", DsnName: "db", StepIndex: 1, SqlStatement: "UPDATE accounts SET balance=balance-10 WHERE id=1"}
	_, err := f.e.Execute(f.ctx, req)
	require.ErrorContains(t, err, "SQL committed; mirror reconciliation required")
	require.True(t, closed.Load())
	require.Equal(t, int64(90), f.balance(t, 1))
	require.NoError(t, f.engine.Close())
	reopened, err := store.Open(statePath, make([]byte, 32))
	require.NoError(t, err)
	defer reopened.Close()
	record, err := reopened.GetBranch(xid, RequestKey(req))
	require.NoError(t, err)
	require.True(t, record.ForwardAllowed)
	require.Equal(t, taxonomy.StatusTrying, record.Status)
	undo, err := loadUndo(f.ctx, f.d.control, f.d, record)
	require.NoError(t, err)
	require.Equal(t, "prepared", undo.Outcome)
	engine, err := tc.NewEngine(reopened, tc.Options{Address: "recovered-" + uuid.NewString(), RecoveryInterval: time.Hour})
	require.NoError(t, err)
	defer engine.Close()
	recovered := NewATExecutor(reopened, engine)
	recovered.sources["db"] = f.d
	out, err := recovered.Execute(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, record.BranchID, out.BranchId)
	require.Equal(t, int64(90), f.balance(t, 1), "reconciliation must not repeat physical DML")
	record, err = reopened.GetBranch(xid, RequestKey(req))
	require.NoError(t, err)
	require.True(t, record.ForwardAllowed)
	require.Equal(t, taxonomy.StatusTried, record.Status)
	require.NoError(t, recovered.Rollback(f.ctx, record))
	require.Equal(t, int64(100), f.balance(t, 1))
}

func TestSQLExistingSourceEvidenceErrorsNeverDeclareClean(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	xid := f.begin(t)
	req := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", DsnName: "db", StepIndex: 1, SqlStatement: "UPDATE accounts SET balance=90 WHERE id=1"}
	out, err := f.e.Execute(f.ctx, req)
	require.NoError(t, err)
	record, err := f.s.GetBranchByID(xid, out.BranchId)
	require.NoError(t, err)
	record.Status = taxonomy.StatusTrying
	record.BeforeImageJSON = ""
	record.AfterImageJSON = ""
	record.ForwardResultJSON = ""
	require.NoError(t, f.s.PutJSON(store.BucketBranchControl, store.BranchKey(xid, record.IdempotencyKey), record))
	f.raw(t, "UPDATE seata_agent_undo_log SET record_json='corrupt' WHERE xid=?", xid)
	_, err = f.e.ExecutePrepared(f.ctx, req, record)
	require.Error(t, err)
	current, err := f.s.GetBranchByID(xid, out.BranchId)
	require.NoError(t, err)
	require.True(t, current.ForwardAllowed)
	require.Equal(t, taxonomy.StatusTrying, current.Status)
	require.Equal(t, int64(90), f.balance(t, 1))
}

func TestSQLValidateRequestAndPreparedAuthorization(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	xid := f.begin(t)
	req := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", DsnName: "db", StepIndex: 1, SqlStatement: "UPDATE accounts SET balance=90 WHERE id=1"}
	require.NoError(t, f.e.ValidateRequest(f.ctx, req))
	records, err := f.s.ListBranches(xid)
	require.NoError(t, err)
	require.Empty(t, records, "validation must not reserve a control branch")
	synthetic, err := syntheticRequest(req)
	require.NoError(t, err)
	prepared, err := f.s.PrepareBranchExecution(synthetic)
	require.NoError(t, err)
	require.False(t, prepared.Record.ForwardAllowed)
	_, err = f.e.ExecutePrepared(f.ctx, req, prepared.Record)
	require.NoError(t, err)
	current, err := f.s.GetBranchByID(xid, prepared.Record.BranchID)
	require.NoError(t, err)
	require.True(t, current.ForwardAllowed)
	require.Equal(t, taxonomy.StatusTried, current.Status)
	require.NoError(t, f.engine.Rollback(f.ctx, xid))
	require.Equal(t, int64(100), f.balance(t, 1))
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	require.True(t, errors.Is(f.e.ValidateRequest(ctx, req), context.Canceled))
}

// rollbackDisconnectConnector preserves the actual SQLite connection, statements,
// results, and transactions. Its sole fault is closing the physical connection
// immediately before the real driver's Rollback call, after observing its row.
type rollbackDisconnectConnector struct {
	driver     *sqlite3.SQLiteDriver
	dsn        string
	disconnect bool
	observed   *localRollbackObservation
}

type localRollbackObservation struct {
	mu                sync.Mutex
	updates           int
	rollbackCalls     int
	physicalRollbacks int
	balance           int64
	readErr           error
	closeErr          error
	rollbackErr       error
}

func (c *rollbackDisconnectConnector) Connect(context.Context) (driver.Conn, error) {
	raw, err := c.driver.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	conn := raw.(*sqlite3.SQLiteConn)
	conn.RegisterUpdateHook(func(operation int, _, table string, _ int64) {
		if operation == sqlite3.SQLITE_UPDATE && table == "accounts" {
			c.observed.mu.Lock()
			c.observed.updates++
			c.observed.mu.Unlock()
		}
	})
	conn.RegisterRollbackHook(func() {
		c.observed.mu.Lock()
		c.observed.physicalRollbacks++
		c.observed.mu.Unlock()
	})
	return &rollbackDisconnectConn{SQLiteConn: conn, connector: c}, nil
}

func (c *rollbackDisconnectConnector) Driver() driver.Driver { return c.driver }

type rollbackDisconnectConn struct {
	*sqlite3.SQLiteConn
	connector *rollbackDisconnectConnector
	closed    atomic.Bool
}

func (c *rollbackDisconnectConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.SQLiteConn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &rollbackDisconnectTx{Tx: tx, conn: c}, nil
}

func (c *rollbackDisconnectConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	return c.SQLiteConn.Close()
}

func (c *rollbackDisconnectConn) IsValid() bool { return !c.closed.Load() }

type rollbackDisconnectTx struct {
	driver.Tx
	conn *rollbackDisconnectConn
}

func (tx *rollbackDisconnectTx) Rollback() error {
	balance, readErr := readRollbackBalance(tx.conn.SQLiteConn)
	var closeErr error
	if tx.conn.connector.disconnect {
		closeErr = tx.conn.Close()
	}
	// Always invoke the real driver transaction. The closed-handle error is
	// produced by SQLite itself; no SQL result or acknowledgement is fabricated.
	rollbackErr := tx.Tx.Rollback()
	observed := tx.conn.connector.observed
	observed.mu.Lock()
	observed.rollbackCalls++
	observed.balance, observed.readErr = balance, readErr
	observed.closeErr, observed.rollbackErr = closeErr, rollbackErr
	observed.mu.Unlock()
	return errors.Join(closeErr, rollbackErr)
}

func readRollbackBalance(conn *sqlite3.SQLiteConn) (int64, error) {
	rows, err := conn.QueryContext(context.Background(), "SELECT balance FROM accounts WHERE id=1", nil)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	values := make([]driver.Value, 1)
	if err := rows.Next(values); err != nil {
		return 0, err
	}
	balance, ok := values[0].(int64)
	if !ok {
		return 0, fmt.Errorf("SQLite balance has unexpected type %T", values[0])
	}
	return balance, nil
}

// database/sql marks a transaction done even when the driver's Rollback fails.
// ErrTxDone alone is consequently not proof of an acknowledged local rollback.
func TestSQLNativeFailureRequiresAcknowledgedLocalRollback(t *testing.T) {
	for _, native := range []bool{true, false} {
		for _, acknowledged := range []bool{false, true} {
			name := map[bool]string{true: "native audit rejected", false: "business update then undo insert rejected"}[native]
			name += "/" + map[bool]string{false: "rollback disconnected", true: "rollback acknowledged"}[acknowledged]
			t.Run(name, func(t *testing.T) {
				dsn := filepath.Join(t.TempDir(), "business.db") + "?_busy_timeout=5000"
				f := newFixture(t, "sqlite3", dsn)
				f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER NOT NULL)")
				f.raw(t, "INSERT INTO accounts VALUES(1,100)")
				f.raw(t, "CREATE TRIGGER reject_agent_undo BEFORE INSERT ON seata_agent_undo_log BEGIN SELECT RAISE(ABORT,'undo unavailable'); END")
				observed := &localRollbackObservation{}
				db := sql.OpenDB(&rollbackDisconnectConnector{driver: &sqlite3.SQLiteDriver{}, dsn: dsn, disconnect: !acknowledged, observed: observed})
				db.SetMaxOpenConns(1)
				dialect := "sqlite"
				if native {
					dialect = "mysql"
				}
				f.e.sources["rollback-ack"] = &dataSource{name: "rollback-ack", dialect: dialect, resource: "rollback-ack-resource", db: db, control: f.d.control, native: native}
				defer func() {
					delete(f.e.sources, "rollback-ack")
					require.NoError(t, db.Close())
				}()
				xid := f.begin(t)
				req := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", DsnName: "rollback-ack", StepIndex: 1, SqlStatement: "UPDATE accounts SET balance=90 WHERE id=1"}
				_, err := f.e.Execute(f.ctx, req)
				if native {
					// This real SQLite source is deliberately not an ATConn. The
					// native path must reject it and still require rollback proof.
					require.ErrorContains(t, err, "native audit requires an actual ATConn")
				} else {
					require.ErrorContains(t, err, "undo unavailable")
				}
				record, err := f.s.GetBranch(xid, RequestKey(req))
				require.NoError(t, err)
				require.Equal(t, !acknowledged, record.ForwardAllowed)
				expected := taxonomy.StatusTrying
				if acknowledged {
					expected = taxonomy.StatusTryFailed
				}
				require.Equal(t, expected, record.Status)
				observed.mu.Lock()
				defer observed.mu.Unlock()
				require.NoError(t, observed.readErr)
				require.NoError(t, observed.closeErr)
				require.Equal(t, 1, observed.rollbackCalls)
				require.Equal(t, 1, observed.physicalRollbacks, "SQLite must actually roll back the local transaction")
				if native {
					require.Zero(t, observed.updates)
					require.Equal(t, int64(100), observed.balance)
				} else {
					require.Equal(t, 1, observed.updates, "the actual business UPDATE must run before the undo marker fails")
					require.Equal(t, int64(90), observed.balance, "the real transaction must contain the business change before rollback")
				}
				if acknowledged {
					require.NoError(t, observed.rollbackErr)
				} else {
					// sqlite3 v1.14.19 maps its closed nil handle to SQLITE_NOMEM;
					// the driver reports "out of memory" rather than a network error.
					var sqliteErr sqlite3.Error
					require.ErrorAs(t, observed.rollbackErr, &sqliteErr)
					require.Equal(t, sqlite3.ErrNomem, sqliteErr.Code)
				}
				require.Equal(t, int64(100), f.balance(t, 1), "an independent real connection must observe the original business row")
				_, err = loadUndo(f.ctx, f.d.control, f.d, record)
				require.ErrorIs(t, err, sql.ErrNoRows)
			})
		}
	}
}
