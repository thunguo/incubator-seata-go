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
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

func persistedRowDiff(t *testing.T, f *fixture, xid string, branchID int64) (*store.BranchControlRecord, RowDiffSummary) {
	t.Helper()
	record, err := f.s.GetBranchByID(xid, branchID)
	require.NoError(t, err)
	require.NotEmpty(t, record.SQLDiffJSON)
	var diff RowDiffSummary
	require.NoError(t, json.Unmarshal([]byte(record.SQLDiffJSON), &diff))
	require.Equal(t, 1, diff.Version)
	require.True(t, diff.Available)
	for _, secretField := range []string{`"dsn_name"`, `"resource_id"`, `"password"`, `"request_fingerprint"`} {
		require.NotContains(t, record.SQLDiffJSON, secretField)
	}
	return record, diff
}

func diffColumn(t *testing.T, row RowDiffRow, name string) RowDiffColumn {
	t.Helper()
	for _, column := range row.Columns {
		if column.Column == name {
			return column
		}
	}
	t.Fatalf("column %q not present in row diff", name)
	return RowDiffColumn{}
}

func TestSQLRowDiffSQLiteCompositePrimaryKeysAndAllDML(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE ledger(tenant TEXT,id BIGINT,balance BIGINT,note TEXT,payload BLOB,PRIMARY KEY(tenant,id))")
	f.raw(t, "INSERT INTO ledger VALUES('a',1,9223372036854775800,NULL,X'00ff'),('a',2,9007199254740993,'before',X'0102'),('b',1,777,'other tenant',NULL)")
	xid := f.begin(t)
	updated := f.exec(t, xid, 1, "UPDATE ledger SET balance=balance-5,note='reviewed',payload=X'0001ff' WHERE tenant='a' AND id IN (1,2)")
	updateRecord, updateDiff := persistedRowDiff(t, f, xid, updated.BranchId)
	require.Equal(t, "ledger", updateDiff.Table)
	require.Equal(t, "UPDATE", updateDiff.Operation)
	require.Equal(t, []string{"tenant", "id"}, updateDiff.PrimaryKeys)
	require.Equal(t, 2, updateDiff.ChangedRows)
	require.Len(t, updateDiff.Rows, 2)
	first := updateDiff.Rows[0]
	require.Equal(t, Value{Kind: "string", Text: "a"}, first.PrimaryKey["tenant"])
	require.Equal(t, Value{Kind: "int", Text: "1"}, first.PrimaryKey["id"])
	require.True(t, first.BeforeExists)
	require.True(t, first.AfterExists)
	require.Equal(t, "updated", first.Change)
	amount := diffColumn(t, first, "balance")
	require.Equal(t, &Value{Kind: "int", Text: "9223372036854775800"}, amount.Before)
	require.Equal(t, &Value{Kind: "int", Text: "9223372036854775795"}, amount.After)
	note := diffColumn(t, first, "note")
	require.Equal(t, &Value{Kind: "null"}, note.Before)
	require.Equal(t, &Value{Kind: "string", Text: "reviewed"}, note.After)
	payload := diffColumn(t, first, "payload")
	require.Equal(t, &Value{Kind: "bytes", Text: "AP8="}, payload.Before)
	require.Equal(t, &Value{Kind: "bytes", Text: "AAH/"}, payload.After)
	require.NotContains(t, FormatRollbackSummary(updateRecord), "restored")
	inserted := f.exec(t, xid, 2, "INSERT INTO ledger(tenant,id,balance,note,payload) VALUES('c',3,9007199254740993,NULL,X'ff00')")
	insertRecord, insertDiff := persistedRowDiff(t, f, xid, inserted.BranchId)
	require.Equal(t, "INSERT", insertDiff.Operation)
	require.Equal(t, "inserted", insertDiff.Rows[0].Change)
	require.False(t, insertDiff.Rows[0].BeforeExists)
	require.True(t, insertDiff.Rows[0].AfterExists)
	require.Nil(t, diffColumn(t, insertDiff.Rows[0], "note").Before)
	require.Equal(t, &Value{Kind: "null"}, diffColumn(t, insertDiff.Rows[0], "note").After)
	deleted := f.exec(t, xid, 3, "DELETE FROM ledger WHERE tenant='a' AND id=1")
	deleteRecord, deleteDiff := persistedRowDiff(t, f, xid, deleted.BranchId)
	require.Equal(t, "DELETE", deleteDiff.Operation)
	require.Equal(t, "deleted", deleteDiff.Rows[0].Change)
	require.True(t, deleteDiff.Rows[0].BeforeExists)
	require.False(t, deleteDiff.Rows[0].AfterExists)
	require.Nil(t, diffColumn(t, deleteDiff.Rows[0], "balance").After)
	require.NoError(t, f.engine.Rollback(f.ctx, xid))
	var balance int64
	var nullable any
	var binary []byte
	require.NoError(t, f.d.db.QueryRow("SELECT balance,note,payload FROM ledger WHERE tenant='a' AND id=1").Scan(&balance, &nullable, &binary))
	require.Equal(t, int64(9223372036854775800), balance)
	require.Nil(t, nullable)
	require.Equal(t, []byte{0, 255}, binary)
	var count int
	require.NoError(t, f.d.db.QueryRow("SELECT count(*) FROM ledger WHERE tenant='c'").Scan(&count))
	require.Equal(t, 0, count)
	// This fixture's handler directly invokes the physical SQL executor. Only
	// after the actual TC rollback completed do we format its terminal audit.
	for _, record := range []*store.BranchControlRecord{updateRecord, insertRecord, deleteRecord} {
		record.Status = taxonomy.StatusRollbacked
		summary := FormatRollbackSummary(record)
		require.Contains(t, summary, "restored table")
		require.Contains(t, summary, `"tenant"=`)
		require.Contains(t, summary, `"id"=`)
		require.Contains(t, summary, " -> ")
	}
	require.Contains(t, FormatRollbackSummary(updateRecord), "int(9223372036854775795) -> int(9223372036854775800)")
	require.Contains(t, FormatRollbackSummary(updateRecord), "bytes(0x0001ff) -> bytes(0x00ff)")
	require.Contains(t, FormatRollbackSummary(insertRecord), " -> <absent>")
	require.Contains(t, FormatRollbackSummary(deleteRecord), "<absent> -> int(9223372036854775795)")
}

func TestSQLRowDiffDirtyWriteNeverClaimsRestoredAndPreservesLock(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE ledger(tenant TEXT,id BIGINT,balance BIGINT,PRIMARY KEY(tenant,id))")
	f.raw(t, "INSERT INTO ledger VALUES('a',1,100)")
	xid := f.begin(t)
	out := f.exec(t, xid, 1, "UPDATE ledger SET balance=80 WHERE tenant='a' AND id=1")
	record, original := persistedRowDiff(t, f, xid, out.BranchId)
	f.raw(t, "UPDATE ledger SET balance=999 WHERE tenant='a' AND id=1")
	require.ErrorIs(t, f.engine.Rollback(f.ctx, xid), ErrDirtyWrite)
	var current int64
	require.NoError(t, f.d.db.QueryRow("SELECT balance FROM ledger WHERE tenant='a' AND id=1").Scan(&current))
	require.Equal(t, int64(999), current)
	persisted, after := persistedRowDiff(t, f, xid, out.BranchId)
	require.Equal(t, original, after)
	require.NotContains(t, FormatRollbackSummary(persisted), "restored")
	branch, err := f.engine.GetBranch(f.ctx, xid, out.BranchId)
	require.NoError(t, err)
	lockable, err := f.engine.Lockable(f.ctx, "unrelated-xid", f.d.resource, branch.LockKey)
	require.NoError(t, err)
	require.False(t, lockable)
	undo, err := loadUndo(f.ctx, f.d.control, f.d, record)
	require.NoError(t, err)
	require.Equal(t, "prepared", undo.Outcome)
	// Verified provider repair to the expected AFTER image permits the actual
	// inverse write; the unrelated writer's value is never overwritten first.
	f.raw(t, "UPDATE ledger SET balance=80 WHERE tenant='a' AND id=1")
	require.NoError(t, f.engine.Rollback(f.ctx, xid))
	require.NoError(t, f.d.db.QueryRow("SELECT balance FROM ledger WHERE tenant='a' AND id=1").Scan(&current))
	require.Equal(t, int64(100), current)
}

func TestSQLRowDiffSourceCommitReconciliationRegeneratesAuditWithoutDMLReplay(t *testing.T) {
	f := sqliteFixture(t)
	f.raw(t, "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance BIGINT)")
	f.raw(t, "INSERT INTO accounts VALUES(1,100)")
	xid := f.begin(t)
	request := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "test-session", StepIndex: 1, DsnName: "db", SqlStatement: "UPDATE accounts SET balance=balance-10 WHERE id=1"}
	out, err := f.e.Execute(f.ctx, request)
	require.NoError(t, err)
	record, expected := persistedRowDiff(t, f, xid, out.BranchId)
	record.Status = taxonomy.StatusTrying
	record.BeforeImageJSON, record.AfterImageJSON, record.SQLDiffJSON, record.ForwardResultJSON = "", "", "", ""
	require.NoError(t, f.s.PutJSON(store.BucketBranchControl, store.BranchKey(xid, record.IdempotencyKey), record))
	restarted := NewATExecutor(f.s, f.engine)
	defer restarted.Close()
	require.NoError(t, restarted.RegisterDataSource("db", "sqlite3", f.d.dbDSN(t)))
	recovered, err := restarted.Execute(f.ctx, request)
	require.NoError(t, err)
	require.Equal(t, out, recovered)
	require.Equal(t, int64(90), f.balance(t, 1))
	_, actual := persistedRowDiff(t, f, xid, out.BranchId)
	require.Equal(t, expected, actual)
	require.NoError(t, restarted.Rollback(f.ctx, record))
	require.Equal(t, int64(100), f.balance(t, 1))
}

func TestSQLRowDiffStableOrderTypedIdentitiesAndInvalidImages(t *testing.T) {
	first := []Value{{Kind: "string", Text: "a"}, {Kind: "int", Text: "1"}, {Kind: "null"}}
	second := []Value{{Kind: "string", Text: "b"}, {Kind: "int", Text: "1"}, {Kind: "bytes", Text: "AP8="}}
	before := Image{Columns: []string{"tenant", "id", "value"}, PrimaryKeys: []string{"tenant", "id"}, Rows: [][]Value{second, first}}
	after := before
	after.Rows = [][]Value{first, second}
	diff, err := ComputeRowDiff(&UndoRecord{Table: "ledger", Operation: "UPDATE", Before: before, After: after})
	require.NoError(t, err)
	require.Zero(t, diff.ChangedRows)
	require.Equal(t, "a", diff.Rows[0].PrimaryKey["tenant"].Text)
	for _, image := range []Image{
		{Columns: []string{"id"}, PrimaryKeys: []string{"id"}, Rows: [][]Value{{{Kind: "null"}}}},
		{Columns: []string{"id"}, PrimaryKeys: []string{"id"}, Rows: [][]Value{{{Kind: "int", Text: "1"}}, {{Kind: "int", Text: "1"}}}},
		{Columns: []string{"id"}, PrimaryKeys: []string{"id"}, Rows: [][]Value{{{Kind: "bytes", Text: "not base64"}}}},
		{Columns: []string{"id", "id"}, PrimaryKeys: []string{"id"}, Rows: [][]Value{{{Kind: "int", Text: "1"}, {Kind: "int", Text: "2"}}}},
		{Columns: []string{"id", "value"}, PrimaryKeys: []string{"id"}, Rows: [][]Value{{{Kind: "int", Text: "1"}}}},
	} {
		_, err := ComputeRowDiff(&UndoRecord{Table: "bad", Operation: "UPDATE", Before: image, After: image})
		require.Error(t, err)
	}
	legacy, err := ComputeRowDiff(&UndoRecord{Table: "legacy", Operation: "UPDATE", Native: true})
	require.NoError(t, err)
	require.False(t, legacy.Available)
	require.Contains(t, legacy.Unavailable, "historical native AT")
	readOnly, err := ComputeRowDiff(&UndoRecord{Operation: "SELECT"})
	require.NoError(t, err)
	require.Empty(t, readOnly.Rows)
	require.NotContains(t, FormatRollbackSummary(&store.BranchControlRecord{SQLDiffJSON: "not JSON", Status: taxonomy.StatusRollbacked}), "restored")
	require.False(t, strings.Contains(FormatRollbackSummary(nil), "restored"))
}

func TestSQLRowDiffSQLTypesAlignDriverProtocolsWithoutChangingUndo(t *testing.T) {
	before := Image{Columns: []string{"id", "count", "label", "payload"}, ColumnTypes: []string{"BIGINT", "BIGINT", "VARCHAR", "BLOB"}, PrimaryKeys: []string{"id"}, Rows: [][]Value{{
		{Kind: "bytes", Text: base64.StdEncoding.EncodeToString([]byte("1"))},
		{Kind: "bytes", Text: base64.StdEncoding.EncodeToString([]byte("9007199254740993"))},
		{Kind: "bytes", Text: base64.StdEncoding.EncodeToString([]byte("000123"))},
		{Kind: "bytes", Text: "AP8="},
	}}}
	after := before
	after.Rows = [][]Value{{{Kind: "int", Text: "1"}, {Kind: "int", Text: "9007199254740992"}, {Kind: "string", Text: "000123"}, {Kind: "bytes", Text: "AP8="}}}
	diff, err := ComputeRowDiff(&UndoRecord{Table: "ledger", Operation: "UPDATE", Before: before, After: after})
	require.NoError(t, err)
	require.Len(t, diff.Rows, 1, "one SQL row cannot become delete+insert due to driver protocol")
	require.Equal(t, Value{Kind: "int", Text: "1"}, diff.Rows[0].PrimaryKey["id"])
	require.Equal(t, &Value{Kind: "int", Text: "9007199254740993"}, diffColumn(t, diff.Rows[0], "count").Before)
	require.Equal(t, &Value{Kind: "int", Text: "9007199254740992"}, diffColumn(t, diff.Rows[0], "count").After)
	require.False(t, diffColumn(t, diff.Rows[0], "label").Changed)
	require.Equal(t, &Value{Kind: "string", Text: "000123"}, diffColumn(t, diff.Rows[0], "label").Before)
	require.False(t, diffColumn(t, diff.Rows[0], "payload").Changed)
	require.Equal(t, "bytes", before.Rows[0][0].Kind, "audit normalization must not mutate authoritative undo")
	unknownType := canonicalDiffValue(Value{Kind: "bytes", Text: "MQ=="}, "")
	require.Equal(t, Value{Kind: "bytes", Text: "MQ=="}, unknownType)
}
