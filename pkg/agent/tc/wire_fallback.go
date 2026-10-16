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

package tc

import (
	"errors"
	"net"
	"syscall"
)

// StartWireServerWithFallback binds the requested loopback address, retrying
// once on an ephemeral port only when that port is already occupied. Explicit
// configurations can retain strict binding with StartWireServer instead.
func StartWireServerWithFallback(e *Engine, address string) (*WireServer, error) {
	server, err := StartWireServer(e, address)
	if err == nil || !errors.Is(err, syscall.EADDRINUSE) {
		return server, err
	}
	host, _, splitErr := net.SplitHostPort(address)
	if splitErr != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, err
	}
	return StartWireServer(e, net.JoinHostPort(host, "0"))
}
