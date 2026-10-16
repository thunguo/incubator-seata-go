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

// Package sqlproxy executes recoverable SQL branches. The authoritative undo
// record lives in the business database, in the SAME transaction as its write.
// bbolt is a routing/cache mirror; there is no cross-database atomicity claim.
package sqlproxy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	nativesql "seata.apache.org/seata-go/v2/pkg/datasource/sql"
	"seata.apache.org/seata-go/v2/pkg/datasource/sql/datasource"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	baserm "seata.apache.org/seata-go/v2/pkg/rm"
	"seata.apache.org/seata-go/v2/pkg/tm"
)

const ToolName = "seata_transactional_sql"
const undoTable = "seata_agent_undo_log"

var ErrDirtyWrite = errors.New("SQL after image changed outside the transaction")
var ErrIncompleteExecution = errors.New("SQL branch has no durable forward outcome; rollback required")

// Image uses explicit SQL types so NULL, binary data, integers, timestamps and
// strings survive JSON persistence without lossy float64 conversion.
type Image struct {
	Columns     []string  `json:"columns"`
	ColumnTypes []string  `json:"column_types,omitempty"`
	PrimaryKeys []string  `json:"primary_keys"`
	Rows        [][]Value `json:"rows"`
}
type Value struct {
	Kind string `json:"kind"`
	Text string `json:"text,omitempty"`
}
type UndoRecord struct {
	Kind        string                       `json:"kind"`
	Version     int                          `json:"version"`
	Fingerprint string                       `json:"request_fingerprint"`
	DSNName     string                       `json:"dsn_name"`
	ResourceID  string                       `json:"resource_id"`
	Operation   string                       `json:"operation"`
	Table       string                       `json:"table"`
	Native      bool                         `json:"native,omitempty"`
	Before      Image                        `json:"before"`
	After       Image                        `json:"after"`
	Response    *pb.TransactionalSQLResponse `json:"response"`
	Outcome     string                       `json:"outcome"`
}
type dataSource struct {
	name, driver, dialect, resource string
	db                              *sql.DB
	control                         *sql.DB
	native                          bool
}
type ATExecutor struct {
	store    *store.Store
	engine   *tc.Engine
	mu       sync.RWMutex
	sources  map[string]*dataSource
	closed   bool
	branches sync.Map
}

var nativeInitMu sync.Mutex

func NewATExecutor(s *store.Store, e *tc.Engine) *ATExecutor {
	return &ATExecutor{store: s, engine: e, sources: map[string]*dataSource{}}
}
func (e *ATExecutor) branchLock(xid, key string) func() {
	v, _ := e.branches.LoadOrStore(store.BranchKey(xid, key), &sync.Mutex{})
	m := v.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

// RegisterDataSource opens a durable source and installs its small undo table.
// Native AT drivers retain the existing seata-go AT resource-manager path.
func (e *ATExecutor) RegisterDataSource(name, driver, dsn string) error {
	if name == "" || e.store == nil || e.engine == nil {
		return errors.New("SQL executor requires store, TC, and data source name")
	}
	dialect, native, openDriver, resource, err := sourceIdentity(driver, dsn)
	if err != nil {
		return err
	}
	if native {
		if !nativeManagerReady() {
			return errors.New("native AT requires existing seata-go InitAT and RM remoting configuration; use mysql/pgx for embedded generic AT")
		}
		nativeInitMu.Lock()
		found := false
		for _, d := range sql.Drivers() {
			if d == nativesql.SeataATMySQLDriver {
				found = true
			}
		}
		if !found {
			nativesql.Init()
		}
		nativeInitMu.Unlock()
	}
	db, err := sql.Open(openDriver, dsn)
	if err != nil {
		return err
	}
	if native && dialect == "postgres" {
		normalizeNativePostgresMetadata()
	}
	if dialect == "sqlite" {
		db.SetMaxOpenConns(1)
	}
	control := db
	if native {
		db.SetMaxIdleConns(0)
		plainDriver := "mysql"
		if dialect == "postgres" {
			plainDriver = "pgx"
		}
		control, err = sql.Open(plainDriver, dsn)
		if err != nil {
			_ = db.Close()
			return err
		}
	}
	cleanup := func() {
		_ = db.Close()
		if control != db {
			_ = control.Close()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err = db.PingContext(ctx); err != nil {
		cleanup()
		return err
	}
	_, err = control.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS "+quote(dialect, undoTable)+" (xid VARCHAR(255) NOT NULL, branch_id BIGINT NOT NULL, record_json TEXT NOT NULL, PRIMARY KEY (xid, branch_id))")
	if err != nil {
		cleanup()
		return fmt.Errorf("install source SQL undo table: %w", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		cleanup()
		return tc.ErrClosed
	}
	if _, exists := e.sources[name]; exists {
		cleanup()
		return errors.New("SQL data source already registered")
	}
	e.sources[name] = &dataSource{name: name, driver: driver, dialect: dialect, resource: resource, db: db, control: control, native: native}
	return nil
}

func nativeManagerReady() (ready bool) {
	defer func() {
		if recover() != nil {
			ready = false
		}
	}()
	return baserm.GetRMRemotingInstance() != nil && datasource.GetDataSourceManager(branch.BranchTypeAT) != nil
}
func (e *ATExecutor) source(name string) (*dataSource, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return nil, tc.ErrClosed
	}
	d := e.sources[name]
	if d == nil {
		return nil, fmt.Errorf("SQL data source %q is not configured", name)
	}
	return d, nil
}
func (e *ATExecutor) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	var errs []error
	for _, s := range e.sources {
		if err := s.db.Close(); err != nil {
			errs = append(errs, err)
		}
		if s.control != s.db {
			if err := s.control.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func RequestKey(r *pb.TransactionalSQLRequest) string {
	return fmt.Sprintf("sql:%d:%s", r.StepIndex, r.DsnName)
}
func syntheticRequest(r *pb.TransactionalSQLRequest) (*pb.ToolPreExecuteRequest, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return &pb.ToolPreExecuteRequest{Xid: r.Xid, SessionId: r.SessionId, StepIndex: r.StepIndex, ToolName: ToolName, Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L1_SQL_AT, IdempotencyKey: RequestKey(r), ForwardArgsJson: string(b)}, nil
}

// ValidateRequest checks source configuration and deterministic SQL syntax before
// a coordinator reserves or authorizes a branch. It performs no business DML.
func (e *ATExecutor) ValidateRequest(ctx context.Context, r *pb.TransactionalSQLRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil || r.DsnName == "" || r.SqlStatement == "" {
		return errors.New("SQL request requires a source and statement")
	}
	d, err := e.source(r.DsnName)
	if err != nil {
		return err
	}
	args, err := bindArguments(r.BindArgsJson)
	if err != nil {
		return err
	}
	parsed, err := parseStatement(r.SqlStatement, d.dialect, args)
	if err != nil {
		return err
	}
	if r.IsQuery != (parsed.operation == "SELECT") {
		return errors.New("SELECT requires is_query=true; writes require is_query=false")
	}
	return nil
}

// failWithoutEffects is called only for a new execution whose source outcome is
// proven absent, or for validation before any forward permission was issued.
func (e *ATExecutor) failWithoutEffects(record *store.BranchControlRecord, cause error) error {
	return e.store.UpdateBranch(record.XID, record.IdempotencyKey, func(current *store.BranchControlRecord) error {
		if current.BranchID != record.BranchID || current.RequestFingerprint != record.RequestFingerprint || current.Status != taxonomy.StatusTrying {
			return store.ErrInvalidTransition
		}
		current.Status = taxonomy.StatusTryFailed
		current.ForwardAllowed = false
		current.ErrorMessage = cause.Error()
		return nil
	})
}

func (e *ATExecutor) authorizeForward(record *store.BranchControlRecord) error {
	if err := e.store.UpdateBranch(record.XID, record.IdempotencyKey, func(current *store.BranchControlRecord) error {
		if current.BranchID != record.BranchID || current.RequestFingerprint != record.RequestFingerprint || current.Status != taxonomy.StatusTrying {
			return store.ErrInvalidTransition
		}
		current.ForwardAllowed = true
		return nil
	}); err != nil {
		return err
	}
	record.ForwardAllowed = true
	return nil
}

func (e *ATExecutor) Execute(ctx context.Context, r *pb.TransactionalSQLRequest) (*pb.TransactionalSQLResponse, error) {
	if r == nil || r.Xid == "" || r.SessionId == "" || r.SqlStatement == "" {
		return nil, errors.New("SQL request requires xid, session, source and statement")
	}
	// Serializing before Prepare makes local duplicate calls observe the durable
	// result rather than both starting a forward execution.
	unlock := e.branchLock(r.Xid, RequestKey(r))
	defer unlock()
	req, err := syntheticRequest(r)
	if err != nil {
		return nil, err
	}
	checked, err := e.store.PrepareBranchExecution(req)
	if err != nil {
		if errors.Is(err, store.ErrExecutionInProgress) {
			record, getErr := e.store.GetBranch(r.Xid, RequestKey(r))
			if getErr != nil {
				return nil, getErr
			}
			return e.reconcile(ctx, r, record)
		}
		return nil, err
	}
	if checked.Decision == pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED {
		return nil, tc.ErrInvalidState
	}
	if checked.Decision == pb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT {
		var out pb.TransactionalSQLResponse
		if err := json.Unmarshal([]byte(checked.CachedResultJSON), &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	// A fresh reservation has never had forward permission, so deterministic
	// validation errors can be marked clean without consulting an unavailable source.
	if err := e.ValidateRequest(ctx, r); err != nil {
		return nil, errors.Join(err, e.failWithoutEffects(checked.Record, err))
	}
	if err := e.authorizeForward(checked.Record); err != nil {
		return nil, err
	}
	return e.executePrepared(ctx, r, checked.Record)
}

// ExecutePrepared accepts the branch identity already allocated by the store.
// The caller must serialize its transaction operations against global decisions.
func (e *ATExecutor) ExecutePrepared(ctx context.Context, r *pb.TransactionalSQLRequest, record *store.BranchControlRecord) (*pb.TransactionalSQLResponse, error) {
	if r == nil || record == nil || record.XID != r.Xid || record.SessionID != r.SessionId || record.Level != taxonomy.L1SQLAT || record.BranchID <= 0 {
		return nil, errors.New("prepared SQL branch identity mismatch")
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if record.ForwardArgsJSON != string(encoded) {
		return nil, store.ErrIdempotencyConflict
	}
	unlock := e.branchLock(record.XID, record.IdempotencyKey)
	defer unlock()
	// Use durable state rather than trusting the caller's potentially stale
	// ForwardAllowed bit. A retry with prior source effects must reconcile before
	// any error can be classified as clean.
	current, err := e.store.GetBranch(record.XID, record.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if current.BranchID != record.BranchID || current.RequestFingerprint != record.RequestFingerprint || current.ForwardArgsJSON != string(encoded) {
		return nil, store.ErrIdempotencyConflict
	}
	if current.Status == taxonomy.StatusTrying {
		if err := e.authorizeForward(current); err != nil {
			return nil, err
		}
	}
	return e.executePrepared(ctx, r, current)
}

// forwardExecution distinguishes a newly rolled-back local transaction from a
// source commit whose outcome still needs reconciliation. Existing source undo
// or TC registration never qualifies as proof that this invocation is fresh.
type forwardExecution struct {
	verifiedFresh   bool
	tx              *sql.Tx
	connection      *sql.Conn
	commitAttempted bool
}

func (e *ATExecutor) executePrepared(ctx context.Context, r *pb.TransactionalSQLRequest, record *store.BranchControlRecord) (out *pb.TransactionalSQLResponse, err error) {
	execution := &forwardExecution{}
	defer func() {
		var rollbackErr error
		if execution.tx != nil {
			rollbackErr = execution.tx.Rollback()
		}
		if execution.connection != nil {
			_ = execution.connection.Close()
		}
		if err != nil && execution.verifiedFresh && !execution.commitAttempted && (execution.tx == nil || rollbackErr == nil) {
			err = errors.Join(err, e.failWithoutEffects(record, err))
		}
	}()
	d, err := e.source(r.DsnName)
	if err != nil {
		return nil, err
	}
	if record.Status != taxonomy.StatusTrying {
		if record.Status == taxonomy.StatusTried || record.Status == taxonomy.StatusCommitted {
			var result pb.TransactionalSQLResponse
			err = json.Unmarshal([]byte(record.ForwardResultJSON), &result)
			return &result, err
		}
		return nil, tc.ErrInvalidState
	}
	// An existing source marker means the forward write committed before its
	// mirror update. Never execute the statement again in this case.
	if u, loadErr := loadUndo(ctx, d.control, d, record); loadErr == nil {
		return e.reconcileUndo(ctx, record, u)
	} else if !errors.Is(loadErr, sql.ErrNoRows) {
		return nil, loadErr
	}
	if _, existingErr := e.engine.GetBranch(ctx, record.XID, record.BranchID); existingErr == nil {
		return nil, ErrIncompleteExecution
	} else if !errors.Is(existingErr, tc.ErrNotFound) {
		return nil, existingErr
	}
	execution.verifiedFresh = true
	args, err := bindArguments(r.BindArgsJson)
	if err != nil {
		return nil, err
	}
	parsed, err := parseStatement(r.SqlStatement, d.dialect, args)
	if err != nil {
		return nil, err
	}
	if r.IsQuery {
		return e.query(ctx, d, r, record, parsed, args, execution)
	}
	if parsed.operation == "SELECT" {
		return nil, errors.New("SELECT requires is_query=true")
	}
	transactionCtx := ctx
	if d.native {
		transactionCtx = tm.InitSeataContext(ctx)
		tm.SetXID(transactionCtx, r.Xid)
	}
	var tx *sql.Tx
	var nativeConnection *sql.Conn
	if d.native {
		nativeConnection, err = d.db.Conn(transactionCtx)
		if err != nil {
			return nil, err
		}
		execution.connection = nativeConnection
		tx, err = nativeConnection.BeginTx(transactionCtx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	} else {
		tx, err = d.db.BeginTx(transactionCtx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	}
	if err != nil {
		return nil, err
	}
	execution.tx = tx
	u := &UndoRecord{Kind: "seata-agent-sql-undo", Version: 1, Fingerprint: record.RequestFingerprint, DSNName: r.DsnName, ResourceID: d.resource, Operation: parsed.operation, Table: parsed.table, Native: d.native, Outcome: "prepared", Response: &pb.TransactionalSQLResponse{BranchId: record.BranchID}}
	if d.native {
		// Existing native AT drivers own their business undo_log and branch IDs.
		// Audit reads use that same physical transaction around its single DML;
		// our marker never generates a second physical compensation.
		if err = captureNativeForwardImages(transactionCtx, tx, nativeConnection, d, parsed, r.SqlStatement, args, u); err != nil {
			return nil, err
		}
	} else {
		if err = executeImages(ctx, tx, d, parsed, args, u); err != nil {
			return nil, err
		}
		locks, lockErr := imageLockKey(u)
		if lockErr != nil {
			return nil, lockErr
		}
		if err = e.register(ctx, record, u, locks); err != nil {
			return nil, err
		}
	}
	var sourceWriter sqlExecer = tx
	if d.native {
		sourceWriter = nativeMarkerWriter{nativeConnection}
	}
	if err = saveUndo(ctx, sourceWriter, d, record, u, true); err != nil {
		return nil, err
	}
	execution.commitAttempted = true
	if err = tx.Commit(); err != nil {
		return nil, fmt.Errorf("SQL commit outcome may be uncertain; retry reconciles durable undo: %w", err)
	}
	if d.native {
		if err = e.register(ctx, record, u, ""); err != nil {
			return nil, fmt.Errorf("native SQL committed; wrapper registration requires reconciliation: %w", err)
		}
	}
	out, err = e.mirror(record, u)
	if err != nil {
		return nil, fmt.Errorf("SQL committed; mirror reconciliation required: %w", err)
	}
	// Do not acquire the TC's XID mutex while holding the source branch mutex:
	// a concurrent timeout callback holds the XID mutex and waits for this
	// branch. The durable TRIED mirror is the agent commit validator's source.
	return out, nil
}

// captureNativeForwardImages adds read-only audit snapshots to the existing
// native AT execution. It deliberately retains ExecContext for INSERT (rather
// than changing it to INSERT RETURNING through QueryContext), preserving the
// native driver's own interceptor, undo builder and physical transaction.
func captureNativeForwardImages(ctx context.Context, tx *sql.Tx, connection *sql.Conn, d *dataSource, parsed *parsedSQL, statement string, args []any, undo *UndoRecord) error {
	audit := nativeAuditReader{connection: connection, dialect: d.dialect}
	keys, err := audit.primaryKeys(ctx, parsed.table)
	if err != nil {
		return err
	}
	for _, assignment := range parsed.updates {
		for _, key := range keys {
			if strings.EqualFold(assignment.Column.Name.O, key) {
				return errors.New("native SQL row auditing requires immutable primary keys")
			}
		}
	}
	if parsed.operation != "INSERT" {
		undo.Before, err = audit.selectImage(ctx, parsed.table, parsed.where, parsed.whereArgs, keys, true)
		if err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, statement, args...)
	if err != nil {
		return err
	}
	undo.Response.RowsAffected, err = result.RowsAffected()
	if err != nil {
		return err
	}
	undo.Response.LastInsertId, _ = result.LastInsertId()
	switch parsed.operation {
	case "INSERT":
		where, keyArgs, keyErr := insertPredicate(parsed.insert, keys, args, undo.Response.LastInsertId, d.dialect)
		if keyErr != nil && d.dialect == "postgres" && len(keys) == 1 && len(parsed.insert.Lists) == 1 {
			omitted := true
			for _, column := range parsed.insert.Columns {
				if strings.EqualFold(column.Name.O, keys[0]) {
					omitted = false
				}
			}
			if omitted {
				// currval is connection-local and cannot observe another writer's
				// generated ID. Keep the public LastInsertId response unchanged.
				var generated int64
				sequence, sequenceErr := audit.query(ctx, "SELECT currval(pg_get_serial_sequence($1, $2))", []any{parsed.table, keys[0]}, nil)
				if sequenceErr != nil || len(sequence.Rows) != 1 || len(sequence.Rows[0]) != 1 {
					return errors.New("identify native PostgreSQL generated primary key")
				}
				generated, err = strconv.ParseInt(sequence.Rows[0][0].Text, 10, 64)
				if err != nil {
					return fmt.Errorf("identify native PostgreSQL generated primary key: %w", err)
				}
				where, keyArgs, keyErr = quote(d.dialect, keys[0])+" = ?", []any{generated}, nil
			}
		}
		if keyErr != nil {
			return keyErr
		}
		undo.After, err = audit.selectImage(ctx, parsed.table, where, keyArgs, keys, false)
		if err != nil {
			return err
		}
		if int64(len(undo.After.Rows)) != undo.Response.RowsAffected {
			return errors.New("native SQL row audit could not identify all inserted rows")
		}
		undo.Before = Image{Columns: undo.After.Columns, ColumnTypes: undo.After.ColumnTypes, PrimaryKeys: keys, Rows: [][]Value{}}
	case "UPDATE":
		where, keyArgs, keyErr := rowsPredicate(undo.Before, d.dialect)
		if keyErr != nil {
			return keyErr
		}
		undo.After, err = audit.selectImage(ctx, parsed.table, where, keyArgs, keys, false)
		if err != nil {
			return err
		}
		if len(undo.After.Rows) != len(undo.Before.Rows) {
			return errors.New("native SQL update changed its audited primary-key row set")
		}
	case "DELETE":
		undo.After = Image{Columns: undo.Before.Columns, ColumnTypes: undo.Before.ColumnTypes, PrimaryKeys: keys, Rows: [][]Value{}}
	default:
		return errors.New("native SQL row auditing requires INSERT, UPDATE or DELETE")
	}
	return nil
}

type nativeAuditReader struct {
	connection *sql.Conn
	dialect    string
}

func (a nativeAuditReader) primaryKeys(ctx context.Context, table string) ([]string, error) {
	query := "SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = 'PRIMARY' ORDER BY ORDINAL_POSITION"
	if a.dialect == "postgres" {
		query = "SELECT k.column_name FROM information_schema.table_constraints t JOIN information_schema.key_column_usage k ON t.constraint_name = k.constraint_name AND t.table_schema = k.table_schema AND t.table_name = k.table_name WHERE t.constraint_type = 'PRIMARY KEY' AND t.table_schema = current_schema() AND t.table_name = $1 ORDER BY k.ordinal_position"
	}
	image, err := a.query(ctx, query, []any{table}, nil)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, row := range image.Rows {
		if len(row) != 1 {
			return nil, errors.New("invalid native SQL primary-key metadata")
		}
		value, err := row[0].SQLValue()
		if err != nil {
			return nil, err
		}
		switch value := value.(type) {
		case string:
			keys = append(keys, value)
		case []byte:
			keys = append(keys, string(value))
		default:
			return nil, errors.New("native SQL primary-key metadata is not text")
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("native SQL row auditing requires a declared primary key")
	}
	return keys, nil
}

func (a nativeAuditReader) selectImage(ctx context.Context, table, where string, args []any, keys []string, lock bool) (Image, error) {
	query := "SELECT * FROM " + quote(a.dialect, table)
	if where != "" {
		query += " WHERE " + where
	}
	if lock {
		query += " FOR UPDATE"
	}
	return a.query(ctx, rebind(a.dialect, query), args, keys)
}

// query uses the native AT connection's public plain Conn on the SAME borrowed
// physical transaction. Plain reads must not reenter PostgreSQL's global AT DML
// interceptor, which intentionally rejects SQLTypeSelect. No extra pool checkout
// or independent control transaction is involved.
func (a nativeAuditReader) query(ctx context.Context, query string, args []any, keys []string) (image Image, err error) {
	if err := ctx.Err(); err != nil {
		return Image{}, err
	}
	err = a.connection.Raw(func(raw any) error {
		connection, ok := raw.(*nativesql.ATConn)
		if !ok {
			return errors.New("native audit requires an actual ATConn")
		}
		named := make([]driver.NamedValue, len(args))
		for i, value := range args {
			named[i] = driver.NamedValue{Ordinal: i + 1, Value: value}
		}
		rows, err := connection.Conn.QueryContext(ctx, query, named)
		if errors.Is(err, driver.ErrSkip) && a.dialect == "mysql" {
			// Preserve database/sql's normal prepared-parameter semantics.
			// MySQL supports ordinary read statements through its native AT
			// prepared wrapper, while PostgreSQL's plain reader above bypasses
			// the intentionally unsupported global SELECT interceptor.
			statement, prepareErr := connection.Conn.PrepareContext(ctx, query)
			if prepareErr != nil {
				return prepareErr
			}
			defer statement.Close()
			reader, ok := statement.(driver.StmtQueryContext)
			if !ok {
				return errors.New("native audit requires context-aware prepared reads")
			}
			rows, err = reader.QueryContext(ctx, named)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		image = Image{Columns: append([]string(nil), rows.Columns()...), PrimaryKeys: append([]string(nil), keys...), Rows: [][]Value{}}
		if metadata, ok := rows.(driver.RowsColumnTypeDatabaseTypeName); ok {
			for i := range image.Columns {
				image.ColumnTypes = append(image.ColumnTypes, metadata.ColumnTypeDatabaseTypeName(i))
			}
		}
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			values := make([]driver.Value, len(image.Columns))
			if err = rows.Next(values); errors.Is(err, io.EOF) {
				return nil
			} else if err != nil {
				return err
			}
			row := make([]Value, len(values))
			for i, value := range values {
				row[i], err = typedValue(value)
				if err != nil {
					return err
				}
			}
			image.Rows = append(image.Rows, row)
		}
	})
	return image, err
}

func (e *ATExecutor) register(ctx context.Context, r *store.BranchControlRecord, u *UndoRecord, locks string) error {
	app, err := (taxonomy.ApplicationData{XID: r.XID, SessionID: r.SessionID, IdempotencyKey: r.IdempotencyKey, Level: taxonomy.L1SQLAT, StepIndex: r.StepIndex, ToolName: ToolName, StateKey: store.BranchKey(r.XID, r.IdempotencyKey)}).Marshal()
	if err != nil {
		return err
	}
	_, err = e.engine.Register(ctx, &tc.BranchSession{XID: r.XID, BranchID: r.BranchID, BranchType: branch.BranchTypeAT, ResourceID: u.ResourceID, ApplicationData: app, LockKey: locks})
	return err
}
func (e *ATExecutor) mirror(record *store.BranchControlRecord, u *UndoRecord) (*pb.TransactionalSQLResponse, error) {
	if u.Kind != "seata-agent-sql-undo" || u.Version != 1 {
		return nil, errors.New("unsupported SQL undo record")
	}
	full, err := json.Marshal(u)
	if err != nil {
		return nil, err
	}
	after, err := json.Marshal(u.After)
	if err != nil {
		return nil, err
	}
	result, err := json.Marshal(u.Response)
	if err != nil {
		return nil, err
	}
	diff, err := ComputeRowDiff(u)
	if err != nil {
		return nil, err
	}
	diffJSON, err := json.Marshal(diff)
	if err != nil {
		return nil, err
	}
	err = e.store.UpdateBranch(record.XID, record.IdempotencyKey, func(r *store.BranchControlRecord) error {
		if r.Status == taxonomy.StatusTrying {
			r.Status = taxonomy.StatusTried
		}
		// Source undo proves a physical commit even if an earlier version did
		// not persist forward permission before entering the source transaction.
		r.ForwardAllowed = true
		r.BeforeImageJSON = string(full)
		r.AfterImageJSON = string(after)
		r.SQLDiffJSON = string(diffJSON)
		r.ForwardResultJSON = string(result)
		return nil
	})
	return u.Response, err
}
func (e *ATExecutor) reconcile(ctx context.Context, r *pb.TransactionalSQLRequest, record *store.BranchControlRecord) (*pb.TransactionalSQLResponse, error) {
	d, err := e.source(r.DsnName)
	if err != nil {
		return nil, err
	}
	u, err := loadUndo(ctx, d.control, d, record)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIncompleteExecution
	}
	if err != nil {
		return nil, err
	}
	if u.Outcome != "prepared" {
		return nil, tc.ErrInvalidState
	}
	return e.reconcileUndo(ctx, record, u)
}

func (e *ATExecutor) reconcileUndo(ctx context.Context, r *store.BranchControlRecord, u *UndoRecord) (*pb.TransactionalSQLResponse, error) {
	if u.Outcome != "prepared" {
		return nil, tc.ErrInvalidState
	}
	if _, err := e.engine.GetBranch(ctx, r.XID, r.BranchID); errors.Is(err, tc.ErrNotFound) {
		if !u.Native {
			return nil, ErrIncompleteExecution
		}
		if err = e.register(ctx, r, u, ""); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return e.mirror(r, u)
}

// Commit/Rollback are idempotent source transactions. A retained outcome marker
// closes the crash gap between source completion and the bbolt terminal CAS.
// The marker can be garbage-collected after the global durable terminal state.
func (e *ATExecutor) Commit(ctx context.Context, r *store.BranchControlRecord) error {
	return e.finish(ctx, r, true)
}
func (e *ATExecutor) Rollback(ctx context.Context, r *store.BranchControlRecord) error {
	return e.finish(ctx, r, false)
}
func (e *ATExecutor) finish(ctx context.Context, r *store.BranchControlRecord, commit bool) error {
	if r == nil {
		return errors.New("SQL branch required")
	}
	unlock := e.branchLock(r.XID, r.IdempotencyKey)
	defer unlock()
	var req pb.TransactionalSQLRequest
	if err := json.Unmarshal([]byte(r.ForwardArgsJSON), &req); err != nil {
		return err
	}
	d, err := e.source(req.DsnName)
	if err != nil {
		return err
	}
	tx, err := d.control.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	u, err := loadUndo(ctx, tx, d, r)
	if errors.Is(err, sql.ErrNoRows) {
		if commit {
			return ErrIncompleteExecution
		}
		return nil
	}
	if err != nil {
		return err
	}
	wanted := "rolled_back"
	if commit {
		wanted = "committed"
	}
	if u.Outcome == wanted {
		return nil
	}
	if u.Outcome != "prepared" {
		return tc.ErrInvalidState
	}
	if !commit && !u.Native && u.Operation != "SELECT" {
		if err = undoImages(ctx, tx, d, u); err != nil {
			return err
		}
	}
	u.Outcome = wanted
	// Retain only a compact outcome tombstone; the heavy undo snapshots can be
	// removed once their source transaction has durably finished.
	u.Before = Image{}
	u.After = Image{}
	// Native rollback is performed by the existing native AT branch, which the
	// TC schedules separately. No second compensation is generated here.
	if err = saveUndo(ctx, tx, d, r, u, false); err != nil {
		return err
	}
	return tx.Commit()
}

type sqlRunner interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}
type sqlExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// The native AT connection publicly embeds its plain Conn. Using that public
// method inside Raw writes the control marker on the same physical transaction
// without creating an undo entry for the undo marker itself.
type nativeMarkerWriter struct{ conn *sql.Conn }

func (w nativeMarkerWriter) ExecContext(ctx context.Context, query string, args ...any) (result sql.Result, err error) {
	err = w.conn.Raw(func(raw any) error {
		conn, ok := raw.(*nativesql.ATConn)
		if !ok {
			return errors.New("native AT driver did not return ATConn")
		}
		named := make([]driver.NamedValue, len(args))
		for i, v := range args {
			named[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
		}
		var e error
		result, e = conn.Conn.ExecContext(ctx, query, named)
		if errors.Is(e, driver.ErrSkip) {
			// MySQL requests database/sql's prepare fallback when interpolation is
			// disabled. This is generated control SQL with string/int64 arguments;
			// use binary hex literals so neither SQL quoting nor NO_BACKSLASH_ESCAPES
			// can change the persisted JSON. Never interpolate a user's SQL here.
			parts := strings.Split(query, "?")
			if len(parts) != len(args)+1 {
				return e
			}
			var b strings.Builder
			b.WriteString(parts[0])
			for i, value := range args {
				switch value := value.(type) {
				case string:
					b.WriteString("X'")
					b.WriteString(hex.EncodeToString([]byte(value)))
					b.WriteByte('\'')
				case int64:
					b.WriteString(strconv.FormatInt(value, 10))
				default:
					return errors.New("unsupported native control argument")
				}
				b.WriteString(parts[i+1])
			}
			result, e = conn.Conn.ExecContext(ctx, b.String(), nil)
		}
		return e
	})
	return result, err
}

func loadUndo(ctx context.Context, q sqlRunner, d *dataSource, r *store.BranchControlRecord) (*UndoRecord, error) {
	rows, err := q.QueryContext(ctx, rebind(d.dialect, "SELECT record_json FROM "+quote(d.dialect, undoTable)+" WHERE xid = ? AND branch_id = ?"), r.XID, r.BranchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	var s string
	if err = rows.Scan(&s); err != nil {
		return nil, err
	}
	var u UndoRecord
	if err = json.Unmarshal([]byte(s), &u); err != nil {
		return nil, err
	}
	if u.Kind != "seata-agent-sql-undo" || u.Version != 1 || u.ResourceID != d.resource || u.Native != d.native || u.Fingerprint != r.RequestFingerprint {
		return nil, errors.New("SQL undo identity mismatch")
	}
	return &u, nil
}
func saveUndo(ctx context.Context, q sqlExecer, d *dataSource, r *store.BranchControlRecord, u *UndoRecord, insert bool) error {
	b, err := json.Marshal(u)
	if err != nil {
		return err
	}
	statement := "UPDATE " + quote(d.dialect, undoTable) + " SET record_json = ? WHERE xid = ? AND branch_id = ?"
	args := []any{string(b), r.XID, r.BranchID}
	if insert {
		statement = "INSERT INTO " + quote(d.dialect, undoTable) + " (xid, branch_id, record_json) VALUES (?, ?, ?)"
		args = []any{r.XID, r.BranchID, string(b)}
	}
	_, err = q.ExecContext(ctx, rebind(d.dialect, statement), args...)
	return err
}

// Fingerprint is useful for callers persisting a prepared SQL request.
func Fingerprint(r *pb.TransactionalSQLRequest) string {
	b, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
