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
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	parser "github.com/arana-db/parser"
	"github.com/arana-db/parser/ast"
	"github.com/arana-db/parser/format"
	parserdriver "github.com/arana-db/parser/test_driver"
	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

func sourceIdentity(driver, dsn string) (dialect string, native bool, openDriver, resource string, err error) {
	openDriver = driver
	identity := dsn
	switch driver {
	case "sqlite3":
		dialect = "sqlite"
		path, _, _ := strings.Cut(strings.TrimPrefix(dsn, "file:"), "?")
		if path == "" || path == ":memory:" || strings.Contains(dsn, "mode=memory") {
			err = errors.New("SQL AT requires a durable SQLite file")
			return
		}
		identity, err = filepath.Abs(path)
		if err != nil {
			return
		}
		if resolved, e := filepath.EvalSymlinks(identity); e == nil {
			identity = resolved
		} else if directory, e := filepath.EvalSymlinks(filepath.Dir(identity)); e == nil {
			identity = filepath.Join(directory, filepath.Base(identity))
		}
	case "mysql", "seata-at-mysql":
		dialect = "mysql"
		native = driver == "seata-at-mysql"
		var cfg *mysql.Config
		cfg, err = mysql.ParseDSN(dsn)
		if err != nil {
			return
		}
		identity = cfg.Net + ":" + cfg.Addr + "/" + cfg.DBName
	case "pgx", "postgres", "postgresql", "seata-at-postgres":
		dialect = "postgres"
		native = driver == "seata-at-postgres"
		if !native {
			openDriver = "pgx"
		}
		var cfg *pgx.ConnConfig
		cfg, err = pgx.ParseConfig(dsn)
		if err != nil {
			return
		}
		identity = fmt.Sprintf("%s:%d/%s", cfg.Host, cfg.Port, cfg.Database)
	default:
		err = fmt.Errorf("unsupported SQL driver %q", driver)
		return
	}
	resource = fmt.Sprintf("agent-sql:%x", sha256.Sum256([]byte(dialect+":"+identity)))
	return
}
func quote(dialect, name string) string {
	q := "\""
	if dialect == "mysql" {
		q = "`"
	}
	parts := strings.Split(name, ".")
	for i, p := range parts {
		parts[i] = q + strings.ReplaceAll(p, q, q+q) + q
	}
	return strings.Join(parts, ".")
}

// rebind only sees generated SQL and restored AST expressions: quoted strings
// and identifiers are preserved while positional markers become PostgreSQL $n.
func rebind(dialect, s string) string {
	if dialect != "postgres" {
		return s
	}
	var b strings.Builder
	quoteByte := byte(0)
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quoteByte != 0 {
			b.WriteByte(c)
			if c == quoteByte {
				if i+1 < len(s) && s[i+1] == quoteByte {
					b.WriteByte(s[i+1])
					i++
				} else {
					quoteByte = 0
				}
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quoteByte = c
			b.WriteByte(c)
			continue
		}
		if c == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func bindArguments(raw []string) ([]any, error) {
	out := make([]any, len(raw))
	for i, s := range raw {
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("SQL argument %d: %w", i, err)
		}
		if err := dec.Decode(new(any)); err != io.EOF {
			return nil, errors.New("SQL argument contains trailing JSON")
		}
		switch v := v.(type) {
		case nil, bool, string:
			out[i] = v
		case json.Number:
			if n, err := v.Int64(); err == nil {
				out[i] = n
			} else {
				n, err := v.Float64()
				if err != nil || math.IsInf(n, 0) || math.IsNaN(n) {
					return nil, errors.New("SQL argument number is out of range")
				}
				out[i] = n
			}
		case map[string]any:
			encoded, ok := v["$binary"].(string)
			if !ok || len(v) != 1 {
				return nil, errors.New("SQL object argument must contain only $binary")
			}
			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, err
			}
			out[i] = decoded
		default:
			return nil, errors.New("SQL arguments must be scalar JSON or $binary")
		}
	}
	return out, nil
}

type parsedSQL struct {
	operation, table, where string
	query                   string
	whereArgs               []any
	insert                  *ast.InsertStmt
	updates                 []*ast.Assignment
	statement               ast.StmtNode
}
type markerVisitor struct {
	markers []*parserdriver.ParamMarkerExpr
}

func (v *markerVisitor) Enter(n ast.Node) (ast.Node, bool) {
	if p, ok := n.(*parserdriver.ParamMarkerExpr); ok {
		v.markers = append(v.markers, p)
	}
	return n, false
}
func (v *markerVisitor) Leave(n ast.Node) (ast.Node, bool) { return n, true }

// The fallback deliberately accepts one single-table standard DML statement.
// Joins, CTEs, UPSERT/REPLACE, limits and primary-key updates are rejected before
// the forward SQL executes; guessing their affected rows would make undo unsafe.
func parseStatement(query, dialect string, args []any) (*parsedSQL, error) {
	normalized, positions, err := normalizeForParser(query, dialect)
	if err != nil {
		return nil, err
	}
	stmts, _, err := parser.New().Parse(normalized, "", "")
	if err != nil {
		return nil, fmt.Errorf("SQL AT parse: %w", err)
	}
	if len(stmts) != 1 {
		return nil, errors.New("SQL AT requires exactly one statement")
	}
	p := &parsedSQL{statement: stmts[0], query: strings.TrimSuffix(strings.TrimSpace(query), ";")}
	var tables *ast.TableRefsClause
	var where ast.ExprNode
	switch s := stmts[0].(type) {
	case *ast.SelectStmt:
		if s.SelectIntoOpt != nil || s.LockInfo != nil {
			return nil, errors.New("side-effecting or locking SELECT is not supported by query mode")
		}
		p.operation = "SELECT"
		return p, nil
	case *ast.InsertStmt:
		if s.IsReplace || s.IgnoreErr || len(s.OnDuplicate) > 0 || s.Select != nil || len(s.Setlist) > 0 || len(s.PartitionNames) > 0 || len(s.Lists) == 0 {
			return nil, errors.New("SQL AT supports INSERT VALUES without conflict clauses")
		}
		p.operation = "INSERT"
		p.insert = s
		tables = s.Table
	case *ast.UpdateStmt:
		if s.MultipleTable || s.Order != nil || s.Limit != nil || s.With != nil || s.IgnoreErr {
			return nil, errors.New("SQL AT supports single-table UPDATE without limit or CTE")
		}
		p.operation = "UPDATE"
		tables = s.TableRefs
		where = s.Where
		p.updates = s.List
	case *ast.DeleteStmt:
		if s.IsMultiTable || s.Order != nil || s.Limit != nil || s.With != nil || s.IgnoreErr {
			return nil, errors.New("SQL AT supports single-table DELETE without limit or CTE")
		}
		p.operation = "DELETE"
		tables = s.TableRefs
		where = s.Where
	default:
		return nil, errors.New("SQL AT supports only SELECT, INSERT, UPDATE and DELETE")
	}
	if tables == nil || tables.TableRefs == nil || tables.TableRefs.Right != nil {
		return nil, errors.New("SQL AT requires a single table")
	}
	ts, ok := tables.TableRefs.Left.(*ast.TableSource)
	if !ok || ts.AsName.O != "" {
		return nil, errors.New("SQL AT table aliases are not supported")
	}
	table, ok := ts.Source.(*ast.TableName)
	if !ok || table.Schema.O != "" {
		return nil, errors.New("SQL AT requires an unqualified table in the configured database")
	}
	p.table = table.Name.O
	if !plainIdentifier(p.table) {
		return nil, errors.New("SQL AT fallback requires simple table identifiers")
	}
	if strings.EqualFold(p.table, undoTable) {
		return nil, errors.New("SQL AT undo table cannot be modified through a tool")
	}
	visitor := &markerVisitor{}
	stmts[0].Accept(visitor)
	if dialect != "mysql" {
		stmts[0].Accept(&portableLiteralVisitor{})
	}
	sort.Slice(visitor.markers, func(i, j int) bool { return visitor.markers[i].Offset < visitor.markers[j].Offset })
	for i, m := range visitor.markers {
		idx := i
		if dialect == "postgres" {
			var exists bool
			idx, exists = positions[m.Offset]
			if !exists {
				return nil, errors.New("SQL AT positional marker mismatch")
			}
		}
		if idx >= len(args) {
			return nil, errors.New("SQL AT bind argument missing")
		}
		m.Order = idx
		m.SetValue(args[idx])
	}
	if dialect != "postgres" && len(visitor.markers) != len(args) {
		return nil, errors.New("SQL AT bind argument count mismatch")
	}
	if dialect == "postgres" {
		for _, idx := range positions {
			if idx >= len(args) {
				return nil, errors.New("SQL AT bind argument missing")
			}
		}
	}
	if where != nil {
		var b strings.Builder
		flags := format.RestoreStringSingleQuotes | format.RestoreKeyWordUppercase | format.RestoreNameDoubleQuotes
		if dialect == "mysql" {
			flags = format.DefaultRestoreFlags
		}
		if err = where.Restore(format.NewRestoreCtx(flags, &b)); err != nil {
			return nil, err
		}
		p.where = b.String()
		v := &markerVisitor{}
		where.Accept(v)
		for _, m := range v.markers {
			p.whereArgs = append(p.whereArgs, args[m.Order])
		}
	}
	var checked strings.Builder
	if err := p.statement.Restore(format.NewRestoreCtx(format.DefaultRestoreFlags, &checked)); err != nil {
		return nil, err
	}
	return p, nil
}

type portableLiteralVisitor struct{}

func (*portableLiteralVisitor) Enter(n ast.Node) (ast.Node, bool) {
	if value, ok := n.(ast.ValueExpr); ok {
		value.GetType().Charset = ""
	}
	return n, false
}
func (*portableLiteralVisitor) Leave(n ast.Node) (ast.Node, bool) { return n, true }

func plainIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}

// normalizeForParser understands PostgreSQL $n markers and ANSI quoted names.
// It retains marker byte offsets and rejects comments/dollar-quoted strings in
// the fallback path rather than accidentally interpreting SQL text as markers.
func normalizeForParser(s, dialect string) (string, map[int]int, error) {
	var b strings.Builder
	positions := map[int]int{}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' || c == '"' || c == '`' {
			end := c
			b.WriteByte(c)
			if c == '"' && dialect != "mysql" {
				out := b.String()
				b.Reset()
				b.WriteString(out[:len(out)-1])
				b.WriteByte('`')
			}
			closed := false
			for i++; i < len(s); i++ {
				v := s[i]
				if v == end {
					if i+1 < len(s) && s[i+1] == end {
						b.WriteByte(v)
						b.WriteByte(v)
						i++
						continue
					}
					if end == '"' && dialect != "mysql" {
						b.WriteByte('`')
					} else {
						b.WriteByte(v)
					}
					closed = true
					break
				}
				b.WriteByte(v)
			}
			if !closed {
				return "", nil, errors.New("unterminated SQL quote")
			}
			continue
		}
		if i+1 < len(s) && ((c == '-' && s[i+1] == '-') || (c == '/' && s[i+1] == '*')) {
			return "", nil, errors.New("SQL comments are not supported by AT fallback")
		}
		if dialect == "postgres" && c == '$' {
			j := i + 1
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j == i+1 {
				return "", nil, errors.New("PostgreSQL dollar quoting is not supported by AT fallback")
			}
			n, err := strconv.Atoi(s[i+1 : j])
			if err != nil || n < 1 {
				return "", nil, errors.New("invalid PostgreSQL argument index")
			}
			positions[b.Len()] = n - 1
			b.WriteByte('?')
			i = j - 1
			continue
		}
		b.WriteByte(c)
	}
	return b.String(), positions, nil
}

func typedValue(v any) (Value, error) {
	switch v := v.(type) {
	case nil:
		return Value{Kind: "null"}, nil
	case int64:
		return Value{Kind: "int", Text: strconv.FormatInt(v, 10)}, nil
	case float64:
		return Value{Kind: "float", Text: strconv.FormatFloat(v, 'g', -1, 64)}, nil
	case bool:
		return Value{Kind: "bool", Text: strconv.FormatBool(v)}, nil
	case string:
		return Value{Kind: "string", Text: v}, nil
	case []byte:
		return Value{Kind: "bytes", Text: base64.StdEncoding.EncodeToString(v)}, nil
	case time.Time:
		return Value{Kind: "time", Text: v.Format(time.RFC3339Nano)}, nil
	default:
		return Value{}, fmt.Errorf("unsupported SQL image type %T", v)
	}
}
func (v Value) SQLValue() (any, error) {
	switch v.Kind {
	case "null":
		return nil, nil
	case "int":
		return strconv.ParseInt(v.Text, 10, 64)
	case "float":
		return strconv.ParseFloat(v.Text, 64)
	case "bool":
		return strconv.ParseBool(v.Text)
	case "bytes":
		return base64.StdEncoding.DecodeString(v.Text)
	case "string":
		return v.Text, nil
	case "time":
		return time.Parse(time.RFC3339Nano, v.Text)
	default:
		return nil, errors.New("unknown persisted SQL value type")
	}
}
func readImage(rows *sql.Rows, keys []string) (Image, error) {
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return Image{}, err
	}
	im := Image{Columns: columns, PrimaryKeys: keys, Rows: [][]Value{}}
	metadata, err := rows.ColumnTypes()
	if err != nil {
		return Image{}, err
	}
	for _, column := range metadata {
		im.ColumnTypes = append(im.ColumnTypes, column.DatabaseTypeName())
	}
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err = rows.Scan(pointers...); err != nil {
			return Image{}, err
		}
		row := make([]Value, len(columns))
		for i, v := range values {
			row[i], err = typedValue(v)
			if err != nil {
				return Image{}, err
			}
		}
		im.Rows = append(im.Rows, row)
	}
	return im, rows.Err()
}
func selectImage(ctx context.Context, q sqlRunner, d *dataSource, table, where string, args []any, keys []string, lock bool) (Image, error) {
	statement := "SELECT * FROM " + quote(d.dialect, table)
	if where != "" {
		statement += " WHERE " + where
	}
	if lock && d.dialect != "sqlite" {
		statement += " FOR UPDATE"
	}
	rows, err := q.QueryContext(ctx, rebind(d.dialect, statement), args...)
	if err != nil {
		return Image{}, err
	}
	return readImage(rows, keys)
}

func primaryKeys(ctx context.Context, tx *sql.Tx, d *dataSource, table string) ([]string, error) {
	var keys []string
	if d.dialect == "sqlite" {
		rows, err := tx.QueryContext(ctx, "PRAGMA table_info("+quote(d.dialect, table)+")")
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		type pair struct {
			order int
			name  string
		}
		var ps []pair
		for rows.Next() {
			var cid, notnull, pk int
			var name, typ string
			var def any
			if err = rows.Scan(&cid, &name, &typ, &notnull, &def, &pk); err != nil {
				return nil, err
			}
			if pk > 0 {
				ps = append(ps, pair{pk, name})
			}
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
		sort.Slice(ps, func(i, j int) bool { return ps[i].order < ps[j].order })
		for _, p := range ps {
			keys = append(keys, p.name)
		}
	} else {
		query := "SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = 'PRIMARY' ORDER BY ORDINAL_POSITION"
		if d.dialect == "postgres" {
			query = "SELECT a.attname FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum WHERE i.indisprimary AND n.nspname = current_schema() AND c.relname = ? ORDER BY k.ord"
		}
		rows, err := tx.QueryContext(ctx, rebind(d.dialect, query), table)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			if err = rows.Scan(&key); err != nil {
				return nil, err
			}
			keys = append(keys, key)
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("SQL AT requires a declared primary key")
	}
	return keys, nil
}

func executeImages(ctx context.Context, tx *sql.Tx, d *dataSource, p *parsedSQL, args []any, u *UndoRecord) error {
	keys, err := primaryKeys(ctx, tx, d, p.table)
	if err != nil {
		return err
	}
	// Trigger side effects cannot be inferred from the target table's image.
	if err = rejectTriggers(ctx, tx, d, p.table); err != nil {
		return err
	}
	if err = rejectGeneratedAndCascades(ctx, tx, d, p.table); err != nil {
		return err
	}
	for _, assignment := range p.updates {
		for _, key := range keys {
			if strings.EqualFold(assignment.Column.Name.O, key) {
				return errors.New("SQL AT primary-key updates are unsupported")
			}
		}
	}
	if p.operation != "INSERT" {
		u.Before, err = selectImage(ctx, tx, d, p.table, p.where, p.whereArgs, keys, true)
		if err != nil {
			return err
		}
	}
	if p.operation == "INSERT" && d.dialect == "postgres" {
		rows, queryErr := tx.QueryContext(ctx, p.query+" RETURNING *", args...)
		if queryErr != nil {
			return queryErr
		}
		u.After, err = readImage(rows, keys)
		if err != nil {
			return err
		}
		u.Before = Image{Columns: u.After.Columns, PrimaryKeys: keys, Rows: [][]Value{}}
		u.Response.RowsAffected = int64(len(u.After.Rows))
		return nil
	}
	result, err := tx.ExecContext(ctx, p.query, args...)
	if err != nil {
		return err
	}
	u.Response.RowsAffected, err = result.RowsAffected()
	if err != nil {
		return err
	}
	u.Response.LastInsertId, _ = result.LastInsertId()
	if p.operation == "INSERT" {
		// Obtain literal/bound VALUES keys, or one auto-generated integer key.
		where, whereArgs, keyErr := insertPredicate(p.insert, keys, args, u.Response.LastInsertId, d.dialect)
		if keyErr != nil {
			return keyErr
		}
		u.After, err = selectImage(ctx, tx, d, p.table, where, whereArgs, keys, false)
		if err != nil {
			return err
		}
		if int64(len(u.After.Rows)) != u.Response.RowsAffected {
			return errors.New("SQL AT could not identify all inserted rows")
		}
		u.Before = Image{Columns: u.After.Columns, PrimaryKeys: keys, Rows: [][]Value{}}
	} else if p.operation == "UPDATE" {
		where, keyArgs, keyErr := rowsPredicate(u.Before, d.dialect)
		if keyErr != nil {
			return keyErr
		}
		u.After, err = selectImage(ctx, tx, d, p.table, where, keyArgs, keys, false)
		if err != nil {
			return err
		}
		if len(u.After.Rows) != len(u.Before.Rows) {
			return errors.New("SQL AT update changed its primary-key row set")
		}
	} else {
		u.After = Image{Columns: u.Before.Columns, PrimaryKeys: keys, Rows: [][]Value{}}
	}
	return nil
}
func insertPredicate(s *ast.InsertStmt, keys []string, args []any, lastID int64, dialect string) (string, []any, error) {
	columns := map[string]int{}
	for i, c := range s.Columns {
		columns[strings.ToLower(c.Name.O)] = i
	}
	var clauses []string
	var out []any
	for _, row := range s.Lists {
		var terms []string
		for _, key := range keys {
			index, ok := columns[strings.ToLower(key)]
			var val any
			if !ok {
				if len(keys) != 1 || len(s.Lists) != 1 || lastID == 0 || dialect == "postgres" {
					return "", nil, errors.New("SQL AT INSERT requires explicit primary keys (one generated integer key is supported on SQLite/MySQL)")
				}
				val = lastID
			} else {
				if index >= len(row) {
					return "", nil, errors.New("SQL AT INSERT column/value mismatch")
				}
				switch expr := row[index].(type) {
				case *parserdriver.ParamMarkerExpr:
					val = args[expr.Order]
				case ast.ValueExpr:
					val = expr.GetValue()
				default:
					return "", nil, errors.New("SQL AT INSERT primary key must be literal or bound")
				}
			}
			if val == nil {
				return "", nil, errors.New("SQL AT INSERT primary key cannot be NULL")
			}
			terms = append(terms, quote(dialect, key)+" = ?")
			out = append(out, val)
		}
		clauses = append(clauses, "("+strings.Join(terms, " AND ")+")")
	}
	return strings.Join(clauses, " OR "), out, nil
}
func rowsPredicate(im Image, dialect string) (string, []any, error) {
	if len(im.Rows) == 0 {
		return "1 = 0", nil, nil
	}
	var clauses []string
	var args []any
	for _, row := range im.Rows {
		var parts []string
		for _, key := range im.PrimaryKeys {
			idx := -1
			for i, c := range im.Columns {
				if c == key {
					idx = i
				}
			}
			if idx < 0 || idx >= len(row) {
				return "", nil, errors.New("SQL image primary key is absent")
			}
			v, err := row[idx].SQLValue()
			if err != nil {
				return "", nil, err
			}
			if v == nil {
				return "", nil, errors.New("SQL image NULL primary key")
			}
			parts = append(parts, quote(dialect, key)+" = ?")
			args = append(args, v)
		}
		clauses = append(clauses, "("+strings.Join(parts, " AND ")+")")
	}
	return strings.Join(clauses, " OR "), args, nil
}
func imageLockKey(u *UndoRecord) (string, error) {
	im := u.Before
	if u.Operation == "INSERT" {
		im = u.After
	}
	var keys []string
	for _, row := range im.Rows {
		var vals []Value
		for _, pk := range im.PrimaryKeys {
			for i, col := range im.Columns {
				if col == pk {
					vals = append(vals, row[i])
				}
			}
		}
		if len(vals) != len(im.PrimaryKeys) {
			return "", errors.New("SQL lock image has no primary key")
		}
		b, err := json.Marshal(vals)
		if err != nil {
			return "", err
		}
		keys = append(keys, fmt.Sprintf("%x", sha256.Sum256(b)))
	}
	if len(keys) == 0 {
		return "", nil
	}
	return strings.ToLower(u.Table) + ":" + strings.Join(keys, ","), nil
}
func imageRowsEqual(a, b Image) bool {
	if !reflect.DeepEqual(a.Columns, b.Columns) {
		return false
	}
	encode := func(im Image) []string {
		out := make([]string, len(im.Rows))
		for i, r := range im.Rows {
			x, _ := json.Marshal(r)
			out[i] = string(x)
		}
		sort.Strings(out)
		return out
	}
	return reflect.DeepEqual(encode(a), encode(b))
}
func undoImages(ctx context.Context, tx *sql.Tx, d *dataSource, u *UndoRecord) error {
	target := u.After
	if u.Operation == "DELETE" {
		target = u.Before
	}
	where, args, err := rowsPredicate(target, d.dialect)
	if err != nil {
		return err
	}
	current, err := selectImage(ctx, tx, d, u.Table, where, args, target.PrimaryKeys, true)
	if err != nil {
		return err
	}
	expected := u.After
	if !imageRowsEqual(current, expected) {
		return fmt.Errorf("%w: %s", ErrDirtyWrite, u.Table)
	}
	switch u.Operation {
	case "INSERT":
		_, err = tx.ExecContext(ctx, rebind(d.dialect, "DELETE FROM "+quote(d.dialect, u.Table)+" WHERE "+where), args...)
	case "DELETE":
		for _, row := range u.Before.Rows {
			cols := make([]string, len(u.Before.Columns))
			marks := make([]string, len(cols))
			values := make([]any, len(cols))
			for i, c := range u.Before.Columns {
				cols[i] = quote(d.dialect, c)
				marks[i] = "?"
				values[i], err = row[i].SQLValue()
				if err != nil {
					return err
				}
			}
			_, err = tx.ExecContext(ctx, rebind(d.dialect, "INSERT INTO "+quote(d.dialect, u.Table)+" ("+strings.Join(cols, ",")+") VALUES ("+strings.Join(marks, ",")+")"), values...)
			if err != nil {
				return err
			}
		}
	case "UPDATE":
		for _, row := range u.Before.Rows {
			single := u.Before
			single.Rows = [][]Value{row}
			predicate, keyArgs, keyErr := rowsPredicate(single, d.dialect)
			if keyErr != nil {
				return keyErr
			}
			var sets []string
			var values []any
			for i, c := range u.Before.Columns {
				isKey := false
				for _, pk := range u.Before.PrimaryKeys {
					if c == pk {
						isKey = true
					}
				}
				if isKey {
					continue
				}
				v, valueErr := row[i].SQLValue()
				if valueErr != nil {
					return valueErr
				}
				sets = append(sets, quote(d.dialect, c)+" = ?")
				values = append(values, v)
			}
			if len(sets) == 0 {
				continue
			}
			values = append(values, keyArgs...)
			_, err = tx.ExecContext(ctx, rebind(d.dialect, "UPDATE "+quote(d.dialect, u.Table)+" SET "+strings.Join(sets, ",")+" WHERE "+predicate), values...)
			if err != nil {
				return err
			}
		}
	default:
		return errors.New("unsupported undo SQL operation")
	}
	return err
}
func rejectTriggers(ctx context.Context, tx *sql.Tx, d *dataSource, table string) error {
	query := "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?"
	if d.dialect == "mysql" {
		query = "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = ?"
	}
	if d.dialect == "postgres" {
		query = "SELECT COUNT(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE NOT t.tgisinternal AND n.nspname = current_schema() AND c.relname = ?"
	}
	var n int
	if err := tx.QueryRowContext(ctx, rebind(d.dialect, query), table).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return errors.New("SQL AT generic mode cannot compensate database triggers; use native AT")
	}
	return nil
}

func rejectGeneratedAndCascades(ctx context.Context, tx *sql.Tx, d *dataSource, table string) error {
	if d.dialect == "sqlite" {
		rows, err := tx.QueryContext(ctx, "PRAGMA table_xinfo("+quote(d.dialect, table)+")")
		if err != nil {
			return err
		}
		for rows.Next() {
			var cid, notnull, pk, hidden int
			var name, typ string
			var def any
			if err = rows.Scan(&cid, &name, &typ, &notnull, &def, &pk, &hidden); err != nil {
				rows.Close()
				return err
			}
			if !plainIdentifier(name) || hidden != 0 {
				rows.Close()
				return errors.New("SQL AT fallback does not support generated/hidden columns or complex identifiers")
			}
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		rows, err = tx.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type='table'")
		if err != nil {
			return err
		}
		var tables []string
		for rows.Next() {
			var name string
			if err = rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			tables = append(tables, name)
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, name := range tables {
			rows, err = tx.QueryContext(ctx, "PRAGMA foreign_key_list("+quote(d.dialect, name)+")")
			if err != nil {
				return err
			}
			for rows.Next() {
				var id, seq int
				var target, from, to, onUpdate, onDelete, match string
				if err = rows.Scan(&id, &seq, &target, &from, &to, &onUpdate, &onDelete, &match); err != nil {
					rows.Close()
					return err
				}
				if strings.EqualFold(target, table) && (!safeReferentialAction(onUpdate) || !safeReferentialAction(onDelete)) {
					rows.Close()
					return errors.New("SQL AT fallback cannot compensate cascading foreign-key effects")
				}
			}
			if err = rows.Err(); err != nil {
				rows.Close()
				return err
			}
			rows.Close()
		}
		return nil
	}
	query := "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND (EXTRA LIKE '%GENERATED%' OR COLUMN_NAME REGEXP '[^a-zA-Z0-9_]')"
	cascades := "SELECT COUNT(*) FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE CONSTRAINT_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME=? AND (UPDATE_RULE NOT IN ('NO ACTION','RESTRICT') OR DELETE_RULE NOT IN ('NO ACTION','RESTRICT'))"
	if d.dialect == "postgres" {
		query = "SELECT COUNT(*) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relname=? AND n.nspname=current_schema() AND NOT a.attisdropped AND a.attnum>0 AND (a.attgenerated<>'' OR a.attidentity='a' OR a.attname !~ '^[a-zA-Z_][a-zA-Z0-9_]*$')"
		cascades = "SELECT COUNT(*) FROM pg_constraint f JOIN pg_class c ON c.oid=f.confrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE f.contype='f' AND c.relname=? AND n.nspname=current_schema() AND (f.confdeltype NOT IN ('a','r') OR f.confupdtype NOT IN ('a','r'))"
	}
	for _, statement := range []string{query, cascades} {
		var count int
		if err := tx.QueryRowContext(ctx, rebind(d.dialect, statement), table).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("SQL AT fallback cannot compensate generated columns, complex identifiers or cascading foreign keys")
		}
	}
	return nil
}
func safeReferentialAction(action string) bool { return action == "NO ACTION" || action == "RESTRICT" }

func (e *ATExecutor) query(ctx context.Context, d *dataSource, r *pb.TransactionalSQLRequest, record *store.BranchControlRecord, p *parsedSQL, args []any, execution *forwardExecution) (*pb.TransactionalSQLResponse, error) {
	if p.operation != "SELECT" {
		return nil, errors.New("is_query=true accepts SELECT only")
	}
	tx, err := d.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, err
	}
	execution.tx = tx
	rows, err := tx.QueryContext(ctx, r.SqlStatement, args...)
	if err != nil {
		return nil, err
	}
	im, err := readImage(rows, nil)
	if err != nil {
		return nil, err
	}
	output := make([]map[string]any, 0, len(im.Rows))
	for _, row := range im.Rows {
		item := map[string]any{}
		for i, c := range im.Columns {
			item[c], err = row[i].SQLValue()
			if err != nil {
				return nil, err
			}
		}
		output = append(output, item)
	}
	b, err := json.Marshal(output)
	if err != nil {
		return nil, err
	}
	out := &pb.TransactionalSQLResponse{BranchId: record.BranchID, QueryRowsJson: string(b)}
	u := &UndoRecord{Kind: "seata-agent-sql-undo", Version: 1, Fingerprint: record.RequestFingerprint, DSNName: r.DsnName, ResourceID: d.resource, Operation: "SELECT", Native: d.native, Response: out, Outcome: "prepared"}
	if err = e.register(ctx, record, u, ""); err != nil {
		return nil, err
	}
	if err = saveUndo(ctx, tx, d, record, u, true); err != nil {
		return nil, err
	}
	execution.commitAttempted = true
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return e.mirror(record, u)
}
