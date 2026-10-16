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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

// RowDiffSummary is an audit view of an already captured SQL undo record. It
// contains no connection string, username, password, or source resource URI.
// Values retain their SQL type and lossless textual representation, so clients
// never have to parse a 64-bit integer through a JSON floating-point number.
type RowDiffSummary struct {
	Version     int          `json:"version"`
	Table       string       `json:"table"`
	Operation   string       `json:"operation"`
	PrimaryKeys []string     `json:"primary_keys"`
	Available   bool         `json:"available"`
	Unavailable string       `json:"unavailable_reason,omitempty"`
	ChangedRows int          `json:"changed_rows"`
	Rows        []RowDiffRow `json:"rows"`
}

type RowDiffRow struct {
	PrimaryKey   map[string]Value `json:"primary_key"`
	Change       string           `json:"change"`
	BeforeExists bool             `json:"before_exists"`
	AfterExists  bool             `json:"after_exists"`
	Columns      []RowDiffColumn  `json:"columns"`
}

// A nil Before or After means the column/row was absent. SQL NULL is an actual
// non-nil Value{Kind:"null"}, which is different from an absent row.
type RowDiffColumn struct {
	Column  string `json:"column"`
	Before  *Value `json:"before"`
	After   *Value `json:"after"`
	Changed bool   `json:"changed"`
}

// ComputeRowDiff aligns rows by their complete typed composite primary key. Its
// order is independent of SELECT row order, while columns follow schema order.
// It is descriptive only: it never performs DML or labels a rollback complete.
func ComputeRowDiff(undo *UndoRecord) (RowDiffSummary, error) {
	if undo == nil {
		return RowDiffSummary{}, errors.New("SQL row diff requires an undo record")
	}
	diff := RowDiffSummary{Version: 1, Table: undo.Table, Operation: strings.ToUpper(undo.Operation), Available: true, PrimaryKeys: []string{}, Rows: []RowDiffRow{}}
	if diff.Operation == "SELECT" {
		return diff, nil
	}
	if diff.Operation != "INSERT" && diff.Operation != "UPDATE" && diff.Operation != "DELETE" {
		return RowDiffSummary{}, errors.New("SQL row diff requires INSERT, UPDATE, DELETE or SELECT")
	}
	if diff.Table == "" {
		return RowDiffSummary{}, errors.New("SQL row diff requires a table name")
	}
	if len(undo.Before.Columns) == 0 && len(undo.After.Columns) == 0 && undo.Native {
		diff.Available = false
		diff.Unavailable = "historical native AT record has no captured row images"
		return diff, nil
	}
	keys := undo.Before.PrimaryKeys
	if len(keys) == 0 {
		keys = undo.After.PrimaryKeys
	}
	if len(keys) == 0 || len(undo.Before.PrimaryKeys) > 0 && len(undo.After.PrimaryKeys) > 0 && !reflect.DeepEqual(undo.Before.PrimaryKeys, undo.After.PrimaryKeys) {
		return RowDiffSummary{}, errors.New("SQL row diff requires consistent primary-key metadata")
	}
	diff.PrimaryKeys = append(diff.PrimaryKeys, keys...)
	columnTypes := map[string]string{}
	for _, image := range []Image{undo.Before, undo.After} {
		if len(image.ColumnTypes) != 0 && len(image.ColumnTypes) != len(image.Columns) {
			return RowDiffSummary{}, errors.New("SQL row diff column-type metadata count mismatch")
		}
		for index, databaseType := range image.ColumnTypes {
			if databaseType != "" {
				columnTypes[image.Columns[index]] = databaseType
			}
		}
	}
	before, err := diffRowsByKey(undo.Before, keys, columnTypes)
	if err != nil {
		return RowDiffSummary{}, err
	}
	after, err := diffRowsByKey(undo.After, keys, columnTypes)
	if err != nil {
		return RowDiffSummary{}, err
	}
	columns := append([]string(nil), undo.Before.Columns...)
	seenColumns := make(map[string]bool, len(columns))
	for _, name := range columns {
		seenColumns[name] = true
	}
	for _, name := range undo.After.Columns {
		if !seenColumns[name] {
			columns = append(columns, name)
			seenColumns[name] = true
		}
	}
	rowKeys := make([]string, 0, len(before)+len(after))
	for key := range before {
		rowKeys = append(rowKeys, key)
	}
	for key := range after {
		if _, exists := before[key]; !exists {
			rowKeys = append(rowKeys, key)
		}
	}
	sort.Strings(rowKeys)
	for _, key := range rowKeys {
		old, oldExists := before[key]
		current, currentExists := after[key]
		row := RowDiffRow{PrimaryKey: make(map[string]Value, len(keys)), BeforeExists: oldExists, AfterExists: currentExists, Change: "unchanged", Columns: []RowDiffColumn{}}
		identity := old
		if !oldExists {
			identity = current
			row.Change = "inserted"
		} else if !currentExists {
			row.Change = "deleted"
		}
		for _, primaryKey := range keys {
			row.PrimaryKey[primaryKey] = identity[primaryKey]
		}
		for _, column := range columns {
			change := RowDiffColumn{Column: column}
			if value, exists := old[column]; exists && oldExists {
				copy := value
				change.Before = &copy
			}
			if value, exists := current[column]; exists && currentExists {
				copy := value
				change.After = &copy
			}
			change.Changed = !reflect.DeepEqual(change.Before, change.After)
			if change.Changed && row.Change == "unchanged" {
				row.Change = "updated"
			}
			row.Columns = append(row.Columns, change)
		}
		if row.Change != "unchanged" {
			diff.ChangedRows++
		}
		diff.Rows = append(diff.Rows, row)
	}
	return diff, nil
}

func diffRowsByKey(image Image, keys []string, columnTypes map[string]string) (map[string]map[string]Value, error) {
	index := make(map[string]int, len(image.Columns))
	for position, name := range image.Columns {
		if _, exists := index[name]; exists || name == "" {
			return nil, errors.New("SQL row diff has duplicate or empty column metadata")
		}
		index[name] = position
	}
	result := make(map[string]map[string]Value, len(image.Rows))
	for _, values := range image.Rows {
		if len(values) != len(image.Columns) {
			return nil, errors.New("SQL row diff column/value count mismatch")
		}
		canonical := make([]Value, len(values))
		for position, value := range values {
			if _, err := value.SQLValue(); err != nil {
				return nil, fmt.Errorf("invalid SQL row diff value: %w", err)
			}
			canonical[position] = canonicalDiffValue(value, columnTypes[image.Columns[position]])
		}
		identity := make([]Value, len(keys))
		for i, key := range keys {
			position, exists := index[key]
			if !exists || values[position].Kind == "null" {
				return nil, errors.New("SQL row diff has a missing or NULL primary key")
			}
			identity[i] = canonical[position]
		}
		encoded, err := json.Marshal(identity)
		if err != nil {
			return nil, err
		}
		if _, exists := result[string(encoded)]; exists {
			return nil, errors.New("SQL row diff has duplicate primary-key rows")
		}
		row := make(map[string]Value, len(values))
		for position, value := range canonical {
			row[image.Columns[position]] = value
		}
		result[string(encoded)] = row
	}
	return result, nil
}

// Protocol representations are normalized only using declared database types.
// Numeric-looking VARCHAR/BLOB values retain their textual/binary identity.
// The authoritative undo images remain untouched and retain their original
// driver kinds for backward-compatible dirty-write comparisons and restoration.
func canonicalDiffValue(value Value, databaseType string) Value {
	if value.Kind != "bytes" && value.Kind != "string" {
		return value
	}
	text := value.Text
	if value.Kind == "bytes" {
		decoded, err := base64.StdEncoding.DecodeString(value.Text)
		if err != nil {
			return value
		}
		text = string(decoded)
	}
	databaseType = strings.ToUpper(strings.TrimSpace(databaseType))
	if index := strings.IndexByte(databaseType, '('); index >= 0 {
		databaseType = databaseType[:index]
	}
	databaseType = strings.TrimSpace(strings.ReplaceAll(databaseType, "UNSIGNED", ""))
	switch databaseType {
	case "TINYINT", "SMALLINT", "MEDIUMINT", "INT", "INTEGER", "BIGINT", "INT2", "INT4", "INT8", "SERIAL", "BIGSERIAL", "SMALLSERIAL":
		if number, err := strconv.ParseInt(text, 10, 64); err == nil {
			return Value{Kind: "int", Text: strconv.FormatInt(number, 10)}
		}
		if number, err := strconv.ParseUint(text, 10, 64); err == nil {
			return Value{Kind: "uint", Text: strconv.FormatUint(number, 10)}
		}
	case "FLOAT", "DOUBLE", "DOUBLE PRECISION", "REAL", "FLOAT4", "FLOAT8":
		if number, err := strconv.ParseFloat(text, 64); err == nil {
			return Value{Kind: "float", Text: strconv.FormatFloat(number, 'g', -1, 64)}
		}
	case "DECIMAL", "NUMERIC", "NUMBER":
		return Value{Kind: "decimal", Text: text}
	case "CHAR", "NCHAR", "VARCHAR", "NVARCHAR", "CHARACTER", "CHARACTER VARYING", "TEXT", "TINYTEXT", "MEDIUMTEXT", "LONGTEXT", "ENUM", "SET", "JSON", "JSONB", "UUID":
		if utf8.ValidString(text) {
			return Value{Kind: "string", Text: text}
		}
	}
	return value
}

// FormatRollbackSummary is safe to use in pending transaction inspection: it
// claims restoration only for a durably Rollbacked generic branch. The router
// must call it after physical rollback succeeds, with the terminal status it is
// about to persist. Native AT retains physical undo ownership in its own branch.
func FormatRollbackSummary(record *store.BranchControlRecord) string {
	if record == nil {
		return "SQL rollback audit unavailable."
	}
	var diff RowDiffSummary
	if record.SQLDiffJSON != "" {
		if err := json.Unmarshal([]byte(record.SQLDiffJSON), &diff); err != nil {
			return "SQL rollback row audit is invalid."
		}
		if diff.Version != 1 || diff.Operation != "SELECT" && diff.Operation != "INSERT" && diff.Operation != "UPDATE" && diff.Operation != "DELETE" {
			return "SQL rollback row audit is invalid."
		}
	} else {
		var undo UndoRecord
		if err := json.Unmarshal([]byte(record.BeforeImageJSON), &undo); err != nil {
			return "SQL rollback row audit unavailable."
		}
		var err error
		diff, err = ComputeRowDiff(&undo)
		if err != nil {
			return "SQL rollback row audit unavailable."
		}
	}
	if record.Status != taxonomy.StatusRollbacked {
		return fmt.Sprintf("SQL %s on table %q: %d changed rows; rollback is not confirmed.", diff.Operation, diff.Table, diff.ChangedRows)
	}
	if !diff.Available {
		return "Native AT owns physical rollback; row images are unavailable for this historical native branch."
	}
	if diff.Operation == "SELECT" {
		return "SQL read branch rolled back; no business rows were modified."
	}
	var undo UndoRecord
	_ = json.Unmarshal([]byte(record.BeforeImageJSON), &undo)
	var summary strings.Builder
	if undo.Native {
		fmt.Fprintf(&summary, "Native AT owns physical rollback of table %q; %s inverse row audit (%d changed rows):", diff.Table, diff.Operation, diff.ChangedRows)
	} else {
		fmt.Fprintf(&summary, "SQL rollback restored table %q (%s; %d changed rows):", diff.Table, diff.Operation, diff.ChangedRows)
	}
	for index, row := range diff.Rows {
		if row.Change == "unchanged" {
			continue
		}
		if summary.Len() >= 16<<10 {
			fmt.Fprintf(&summary, " ... remaining rows omitted; full typed audit retains %d rows.", len(diff.Rows)-index)
			break
		}
		summary.WriteString(" {pk:")
		for i, key := range diff.PrimaryKeys {
			if i > 0 {
				summary.WriteString(", ")
			}
			value := row.PrimaryKey[key]
			summary.WriteString(strconv.Quote(key) + "=" + formatDiffValue(&value))
		}
		summary.WriteString("; ")
		first := true
		for _, column := range row.Columns {
			if !column.Changed {
				continue
			}
			if summary.Len() >= 16<<10 {
				summary.WriteString(" ... remaining column values omitted; see the full typed SQL audit")
				break
			}
			if !first {
				summary.WriteString(", ")
			}
			first = false
			// Inverse direction is explicit: actual forward AFTER -> BEFORE.
			summary.WriteString(strconv.Quote(column.Column) + ": " + formatDiffValue(column.After) + " -> " + formatDiffValue(column.Before))
		}
		summary.WriteString("}")
	}
	return summary.String()
}

func formatDiffValue(value *Value) string {
	if value == nil {
		return "<absent>"
	}
	if len(value.Text) > 1024 {
		hash := sha256.Sum256([]byte(value.Text))
		return fmt.Sprintf("%s(length=%d,sha256=%x; content retained in SQL audit)", value.Kind, len(value.Text), hash)
	}
	switch value.Kind {
	case "null":
		return "NULL"
	case "string", "time":
		return value.Kind + "(" + strconv.Quote(value.Text) + ")"
	case "bytes":
		decoded, err := base64.StdEncoding.DecodeString(value.Text)
		if err != nil {
			return "bytes(<invalid base64>)"
		}
		return "bytes(0x" + hex.EncodeToString(decoded) + ")"
	default:
		return value.Kind + "(" + value.Text + ")"
	}
}
