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

package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
)

func TestDaemonLoopbackLifecycle(t *testing.T) {
	// Darwin's AF_UNIX sockaddr is short; avoid the long default testing path.
	dir, err := os.MkdirTemp("/tmp", "seata-daemon-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "agent.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	args := []string{"--socket-path", socket, "--store-path", filepath.Join(dir, "state.db"), "--master-key-path", filepath.Join(dir, "master.key"), "--shadow-dir", filepath.Join(dir, "shadow"), "--tc-address", "127.0.0.1:0", "--http-address", "127.0.0.1:0"}
	go func() { finished <- run(ctx, args, nil, io.Discard) }()
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dialCancel()
	conn, err := grpc.DialContext(dialCtx, "passthrough:///"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}), grpc.WithBlock())
	if err != nil {
		select {
		case startErr := <-finished:
			t.Fatalf("daemon startup: %v (dial: %v)", startErr, err)
		default:
			t.Fatal(err)
		}
	}
	client := pb.NewAgentTransactionServiceClient(conn)
	begin, err := client.BeginTransaction(dialCtx, &pb.BeginTransactionRequest{SessionId: "daemon-smoke", TransactionName: "real-bootstrap"})
	if err != nil {
		t.Fatal(err)
	}
	committed, err := client.CommitTransaction(dialCtx, &pb.CommitTransactionRequest{Xid: begin.Xid})
	if err != nil || !committed.Committed {
		t.Fatalf("commit: %v %v", committed, err)
	}
	_ = conn.Close()
	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("daemon shutdown exceeded bound")
	}
}
