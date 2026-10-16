// Licensed to the Apache Software Foundation (ASF) under one or more
// contributor license agreements.  See the NOTICE file distributed with
// this work for additional information regarding copyright ownership.
// The ASF licenses this file to You under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance with
// the License.  You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tc

import (
	"context"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/config"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

// Bootstrap opens the configured TC backend. The caller owns the store and
// should close the returned server before the engine and store.
func Bootstrap(s *store.Store, c config.TC) (*Engine, *WireServer, error) {
	e, err := NewEngine(s, Options{Mode: c.Mode, Address: c.Address, RemoteAddress: c.Address, RecoveryInterval: c.RecoveryInterval, MaxRetries: c.MaxRetries, LockWaitTimeout: time.Duration(c.LockWaitTimeoutMS) * time.Millisecond})
	if err != nil {
		return nil, nil, err
	}
	if c.Mode == "remote" {
		ctx, cancel := context.WithTimeout(context.Background(), e.opts.CallbackTimeout)
		defer cancel()
		if _, err := e.remote.connect(ctx); err != nil {
			_ = e.Close()
			return nil, nil, err
		}
		return e, nil, nil
	}
	startWire := StartWireServer
	if c.AllowPortFallback {
		startWire = StartWireServerWithFallback
	}
	server, err := startWire(e, c.Address)
	if err != nil {
		_ = e.Close()
		return nil, nil, err
	}
	return e, server, nil
}
