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

package datasource

import (
	"database/sql"
	"database/sql/driver"
	"fmt"
	"path/filepath"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
)

func TestStringScanImagesPreserveTextAndNULL(t *testing.T) {
	for _, declaration := range []string{"TEXT", "VARCHAR(128)", "CHAR(32)"} {
		t.Run(declaration, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "text-images.sqlite")
			db, err := sql.Open("sqlite3", path)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, db.Close()) })
			_, err = db.Exec(fmt.Sprintf("CREATE TABLE images(id INTEGER PRIMARY KEY,note %s)", declaration))
			require.NoError(t, err)
			expected := []any{"before", "", nil, "résumé 'quoted'\nzero\x00tail"}
			for index, value := range expected {
				_, err = db.Exec("INSERT INTO images(id,note) VALUES(?,?)", index+1, value)
				require.NoError(t, err)
			}

			readImages := func(connection *sql.DB) []any {
				rows, err := connection.Query("SELECT note FROM images ORDER BY id")
				require.NoError(t, err)
				defer rows.Close()
				// These are the driver's actual column descriptors, obtained from
				// the database rather than reconstructed ColumnType fixtures.
				columns, err := rows.ColumnTypes()
				require.NoError(t, err)
				require.Len(t, columns, 1)
				var images []any
				for rows.Next() {
					destination := GetScanSlice(columns)
					require.Len(t, destination, 1)
					require.IsType(t, &sql.NullString{}, destination[0])
					require.NoError(t, rows.Scan(destination...))
					valuer, ok := destination[0].(driver.Valuer)
					require.True(t, ok, "text scan destination must expose its SQL value")
					value, err := valuer.Value()
					require.NoError(t, err)
					images = append(images, value)
				}
				require.NoError(t, rows.Err())
				return images
			}

			before := readImages(db)
			require.Len(t, before, len(expected))
			for index, value := range expected {
				require.True(t, DeepEqual(before[index], value), "before image %d differs", index)
			}
			require.False(t, DeepEqual(before[1], before[2]), "empty text must differ from SQL NULL")
			_, err = db.Exec("UPDATE images SET note=CASE WHEN id=3 THEN 'was-null' ELSE NULL END")
			require.NoError(t, err)
			changed := readImages(db)
			require.Len(t, changed, len(before))
			for index := range before {
				require.False(t, DeepEqual(before[index], changed[index]), "dirty image %d was not detected", index)
			}

			// Restore real persisted rows using the captured values, including
			// SQL NULL. Commit and reopen to verify durable image round-tripping.
			transaction, err := db.Begin()
			require.NoError(t, err)
			defer transaction.Rollback()
			for index, value := range before {
				_, err = transaction.Exec("UPDATE images SET note=? WHERE id=?", value, index+1)
				require.NoError(t, err)
			}
			require.NoError(t, transaction.Commit())
			require.NoError(t, db.Close())
			reopened, err := sql.Open("sqlite3", path)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, reopened.Close()) })
			after := readImages(reopened)
			require.Len(t, after, len(before))
			for index, value := range before {
				require.True(t, DeepEqual(after[index], value), "restored image %d differs", index)
			}
		})
	}
}
