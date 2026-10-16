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
	"errors"
	"flag"
	"strings"
	"sync"

	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	nativesql "seata.apache.org/seata-go/v2/pkg/datasource/sql"
	"seata.apache.org/seata-go/v2/pkg/datasource/sql/datasource"
	"seata.apache.org/seata-go/v2/pkg/datasource/sql/types"
	"seata.apache.org/seata-go/v2/pkg/datasource/sql/undo"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	baserm "seata.apache.org/seata-go/v2/pkg/rm"
)

var nativeBridgeState struct {
	sync.Mutex
	engine *tc.Engine
}

// ConfigureNativeATBridge connects the existing native AT driver/manager to the
// embedded TC. Call once during single-threaded daemon bootstrap, before opening
// native SQL sources or installing the agent router. Native APIs are process
// globals: binding a different engine requires a separate daemon process.
// Existing native managers/remoting are deliberately preserved on conflict.
func ConfigureNativeATBridge(e *tc.Engine) error {
	if e == nil {
		return errors.New("native AT bridge requires a TC engine")
	}
	nativeBridgeState.Lock()
	defer nativeBridgeState.Unlock()
	if nativeBridgeState.engine == e {
		return nil
	}
	if nativeBridgeState.engine != nil {
		return errors.New("native AT bridge is already bound to a different TC engine")
	}
	if baserm.GetRMRemotingInstance() != nil || existingATManager() != nil {
		return errors.New("native AT globals are already configured; refusing to overwrite existing manager/remoting")
	}
	bridge := &nativeATBridge{engine: e}
	baserm.SetRMRemotingInstance(bridge)
	if baserm.GetRMRemotingInstance() != bridge {
		return errors.New("native RM remoting is owned by another initializer")
	}
	nativeInitMu.Lock()
	found := false
	for _, name := range sql.Drivers() {
		if name == nativesql.SeataATMySQLDriver {
			found = true
		}
	}
	if !found {
		nativesql.Init()
	}
	nativeInitMu.Unlock()
	flags := flag.NewFlagSet("native-at-defaults", flag.ContinueOnError)
	var cfg undo.Config
	cfg.RegisterFlagsWithPrefix("undo", flags)
	// The native JSON decoder treats base64-looking text as encoded bytes.
	// Its existing protobuf serializer preserves literal strings and integer
	// widths, including PostgreSQL columns reported as JDBC OTHER.
	cfg.LogSerialization = "protobuf"
	var async nativesql.AsyncWorkerConfig
	async.RegisterFlagsWithPrefix("async", flags)
	nativesql.InitAT(cfg, async)
	nativeBridgeState.engine = e
	return nil
}
func existingATManager() (manager baserm.ResourceManager) {
	defer func() {
		if recover() != nil {
			manager = nil
		}
	}()
	return baserm.GetRmCacheInstance().GetResourceManager(branch.BranchTypeAT)
}

type nativeATBridge struct{ engine *tc.Engine }

func (b *nativeATBridge) BranchRegister(p baserm.BranchRegisterParam) (int64, error) {
	return b.engine.Register(context.Background(), &tc.BranchSession{XID: p.Xid, BranchType: p.BranchType, ResourceID: p.ResourceId, ApplicationData: p.ApplicationData, LockKey: p.LockKeys})
}
func (b *nativeATBridge) BranchReport(p baserm.BranchReportParam) error {
	return b.engine.Report(context.Background(), p.Xid, p.BranchId, p.Status)
}
func (b *nativeATBridge) LockQuery(p baserm.LockQueryParam) (bool, error) {
	return b.engine.Lockable(context.Background(), p.Xid, p.ResourceId, p.LockKeys)
}

// The native AT manager's resource cache is the in-process registration
// authority. A TC transaction/row lock is registered later by BranchRegister;
// opening a datasource alone does not create a transaction or network lease.
func (b *nativeATBridge) RegisterResource(resource baserm.Resource) error {
	if resource == nil || resource.GetBranchType() != branch.BranchTypeAT || resource.GetResourceId() == "" {
		return errors.New("native AT resource requires type AT and a resource ID")
	}
	manager := existingATManager()
	if manager == nil {
		return errors.New("native AT resource manager is not installed")
	}
	cached, ok := manager.GetCachedResources().Load(resource.GetResourceId())
	if !ok {
		return errors.New("native AT resource was not cached before registration")
	}
	registered, ok := cached.(baserm.Resource)
	if !ok || registered.GetResourceId() != resource.GetResourceId() || registered.GetBranchType() != branch.BranchTypeAT {
		return errors.New("native AT cached resource identity mismatch")
	}
	return nil
}

var _ baserm.RMRemoting = (*nativeATBridge)(nil)

// PostgreSQL information_schema uses aliases such as "character varying".
// Canonicalize metadata at the new bridge boundary so the existing JDBC mapper
// and its rollback scanner agree, while retaining the native cache implementation.
type nativePostgresMetadata struct{ datasource.TableMetaCache }

func (c nativePostgresMetadata) GetTableMeta(ctx context.Context, database, table string) (*types.TableMeta, error) {
	meta, err := c.TableMetaCache.GetTableMeta(ctx, database, table)
	if err != nil {
		return nil, err
	}
	copyMeta := *meta
	copyMeta.Columns = make(map[string]types.ColumnMeta, len(meta.Columns))
	for name, column := range meta.Columns {
		switch strings.ToUpper(column.DatabaseTypeString) {
		case "CHARACTER VARYING":
			column.DatabaseTypeString = "VARCHAR"
		case "CHARACTER":
			column.DatabaseTypeString = "CHAR"
		}
		copyMeta.Columns[name] = column
	}
	return &copyMeta, nil
}
func normalizeNativePostgresMetadata() {
	cache := datasource.GetTableCache(types.DBTypePostgreSQL)
	if cache != nil {
		if _, wrapped := cache.(nativePostgresMetadata); !wrapped {
			datasource.RegisterTableCache(types.DBTypePostgreSQL, nativePostgresMetadata{cache})
		}
	}
}
