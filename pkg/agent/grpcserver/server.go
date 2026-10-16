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

// Package grpcserver exposes the coordinator over local gRPC transports.
package grpcserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/agent/telemetry"
)

type Server struct {
	pb.UnimplementedAgentTransactionServiceServer
	coordinator *coordinator.Coordinator
	metrics     *telemetry.Metrics
}

func New(c *coordinator.Coordinator, metrics ...*telemetry.Metrics) *Server {
	s := &Server{coordinator: c}
	if len(metrics) > 0 {
		s.metrics = metrics[0]
	}
	return s
}

func rpcError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	code := codes.InvalidArgument
	switch {
	case errors.Is(err, context.Canceled):
		code = codes.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		code = codes.DeadlineExceeded
	case errors.Is(err, store.ErrNotFound), errors.Is(err, tc.ErrNotFound):
		code = codes.NotFound
	case errors.Is(err, coordinator.ErrOwnership), errors.Is(err, rm.ErrCallbackMismatch), errors.Is(err, policy.ErrPolicyViolation), errors.Is(err, policy.ErrContinuityViolation), errors.Is(err, tc.ErrValidationRejected):
		code = codes.PermissionDenied
	case errors.Is(err, store.ErrIdempotencyConflict), errors.Is(err, store.ErrClaimExists):
		code = codes.AlreadyExists
	case errors.Is(err, tc.ErrLockConflict), errors.Is(err, store.ErrExecutionInProgress), errors.Is(err, rm.ErrCallbackInProgress):
		code = codes.Aborted
	case errors.Is(err, tc.ErrClosed), errors.Is(err, tc.ErrNoHandler), errors.Is(err, tc.ErrPending), errors.Is(err, rm.ErrWorkerUnavailable), errors.Is(err, rm.ErrWorkerDisconnected):
		code = codes.Unavailable
	case errors.Is(err, tc.ErrInvalidState), errors.Is(err, store.ErrInvalidTransition), errors.Is(err, tc.ErrAwaitingApproval):
		code = codes.FailedPrecondition
	}
	return status.Error(code, err.Error())
}

func invoke[T any](ctx context.Context, s *Server, operation string, fn func(context.Context) (*T, error)) (*T, error) {
	finish := func(error) {}
	if s.metrics != nil {
		ctx, finish = s.metrics.Start(ctx, operation)
	}
	result, err := fn(ctx)
	finish(err)
	return result, rpcError(err)
}

func (s *Server) BeginTransaction(ctx context.Context, r *pb.BeginTransactionRequest) (*pb.BeginTransactionResponse, error) {
	return invoke(ctx, s, "BeginTransaction", func(ctx context.Context) (*pb.BeginTransactionResponse, error) {
		return s.coordinator.BeginTransaction(ctx, r)
	})
}

func (s *Server) RenewTransactionLease(ctx context.Context, r *pb.RenewLeaseRequest) (*pb.RenewLeaseResponse, error) {
	return invoke(ctx, s, "RenewTransactionLease", func(ctx context.Context) (*pb.RenewLeaseResponse, error) {
		return s.coordinator.RenewTransactionLease(ctx, r)
	})
}

func (s *Server) CommitTransaction(ctx context.Context, r *pb.CommitTransactionRequest) (*pb.CommitTransactionResponse, error) {
	return invoke(ctx, s, "CommitTransaction", func(ctx context.Context) (*pb.CommitTransactionResponse, error) {
		return s.coordinator.CommitTransaction(ctx, r)
	})
}

func (s *Server) RollbackTransaction(ctx context.Context, r *pb.RollbackTransactionRequest) (*pb.RollbackTransactionResponse, error) {
	return invoke(ctx, s, "RollbackTransaction", func(ctx context.Context) (*pb.RollbackTransactionResponse, error) {
		return s.coordinator.RollbackTransaction(ctx, r)
	})
}

func (s *Server) InterceptToolPreExecute(ctx context.Context, r *pb.ToolPreExecuteRequest) (*pb.ToolPreExecuteResponse, error) {
	return invoke(ctx, s, "InterceptToolPreExecute", func(ctx context.Context) (*pb.ToolPreExecuteResponse, error) {
		return s.coordinator.InterceptToolPreExecute(ctx, r)
	})
}

func (s *Server) ReportToolPostExecute(ctx context.Context, r *pb.ToolPostExecuteRequest) (*pb.ToolPostExecuteResponse, error) {
	return invoke(ctx, s, "ReportToolPostExecute", func(ctx context.Context) (*pb.ToolPostExecuteResponse, error) {
		return s.coordinator.ReportToolPostExecute(ctx, r)
	})
}

func (s *Server) ExecuteTransactionalSQL(ctx context.Context, r *pb.TransactionalSQLRequest) (*pb.TransactionalSQLResponse, error) {
	return invoke(ctx, s, "ExecuteTransactionalSQL", func(ctx context.Context) (*pb.TransactionalSQLResponse, error) {
		return s.coordinator.ExecuteTransactionalSQL(ctx, r)
	})
}

func (s *Server) RegisterSecurityClaim(ctx context.Context, r *pb.RegisterClaimRequest) (*pb.RegisterClaimResponse, error) {
	return invoke(ctx, s, "RegisterSecurityClaim", func(ctx context.Context) (*pb.RegisterClaimResponse, error) {
		return s.coordinator.RegisterSecurityClaim(ctx, r)
	})
}

func (s *Server) ListTransactions(ctx context.Context, r *pb.ListTransactionsRequest) (*pb.ListTransactionsResponse, error) {
	return invoke(ctx, s, "ListTransactions", func(ctx context.Context) (*pb.ListTransactionsResponse, error) {
		return s.coordinator.ListTransactions(ctx, r)
	})
}

func (s *Server) ResolveStagedApproval(ctx context.Context, r *pb.ResolveApprovalRequest) (*pb.ResolveApprovalResponse, error) {
	return invoke(ctx, s, "ResolveStagedApproval", func(ctx context.Context) (*pb.ResolveApprovalResponse, error) {
		return s.coordinator.ResolveStagedApproval(ctx, r)
	})
}

func (s *Server) ReplayDeadLetterBranch(ctx context.Context, r *pb.ReplayDLQRequest) (*pb.ReplayDLQResponse, error) {
	return invoke(ctx, s, "ReplayDeadLetterBranch", func(ctx context.Context) (*pb.ReplayDLQResponse, error) {
		return s.coordinator.ReplayDeadLetterBranch(ctx, r)
	})
}

// EstablishCallbackStream binds one worker to one session. The empty command
// acknowledges registration; completed durable receipts may follow immediately
// and are imported even when the daemon restarted without a waiting goroutine.
func (s *Server) EstablishCallbackStream(stream pb.AgentTransactionService_EstablishCallbackStreamServer) (resultErr error) {
	if s.metrics != nil {
		_, finish := s.metrics.Start(stream.Context(), "EstablishCallbackStream")
		defer func() { finish(resultErr) }()
	}
	first, err := stream.Recv()
	if err != nil {
		return rpcError(err)
	}
	session := first.WorkerSessionId
	if session == "" || len(session) > 512 {
		return status.Error(codes.InvalidArgument, "callback worker requires a session ID of at most 512 bytes")
	}
	worker, err := s.coordinator.Router.Callbacks.RegisterWorker(session)
	if err != nil {
		return status.Error(codes.AlreadyExists, err.Error())
	}
	defer worker.Close()
	if first.CommandId != "" {
		if err = s.coordinator.Router.Callbacks.Complete(session, first); err != nil {
			return rpcError(err)
		}
	}
	if err = stream.Send(&pb.SidecarCallbackCommand{SessionId: session}); err != nil {
		return err
	}
	acknowledged := make(chan *pb.SidecarCallbackCommand, 64)
	if first.CommandId != "" {
		if err = stream.Send(receiptACK(first)); err != nil {
			return err
		}
	}
	received := make(chan error, 1)
	go func() {
		for {
			response, recvErr := stream.Recv()
			if recvErr != nil {
				received <- recvErr
				return
			}
			if response.WorkerSessionId != session {
				received <- rm.ErrCallbackMismatch
				return
			}
			if response.CommandId == "" {
				received <- errors.New("callback acknowledgement requires command ID")
				return
			}
			if completeErr := s.coordinator.Router.Callbacks.Complete(session, response); completeErr != nil {
				received <- completeErr
				return
			}
			select {
			case acknowledged <- receiptACK(response):
			case <-stream.Context().Done():
				return
			}
		}
	}()
	for {
		select {
		case <-stream.Context().Done():
			return rpcError(stream.Context().Err())
		case <-worker.Done:
			return status.Error(codes.Unavailable, "callback worker disconnected")
		case recvErr := <-received:
			if errors.Is(recvErr, io.EOF) {
				return nil
			}
			return rpcError(recvErr)
		case command := <-worker.Commands:
			if err = stream.Send(command); err != nil {
				return err
			}
		case ack := <-acknowledged:
			if err = stream.Send(ack); err != nil {
				return err
			}
		}
	}
}

// UNSPECIFIED commands acknowledge durable receipt import; they never execute a
// function. A successful stream Send by a worker alone is not a persistence ACK.
func receiptACK(response *pb.WorkerCallbackResponse) *pb.SidecarCallbackCommand {
	return &pb.SidecarCallbackCommand{CommandId: response.CommandId, SessionId: response.WorkerSessionId, Xid: response.Xid, BranchId: response.BranchId}
}

// ListenUnix refuses non-sockets, sockets belonging to another user, and live
// listeners. Only an unresponsive same-user socket may be reclaimed.
func ListenUnix(path string) (net.Listener, error) {
	if path == "" {
		return nil, errors.New("unix socket path is required")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if info.Mode()&os.ModeSocket == 0 || !ok || stat.Uid != uint32(os.Geteuid()) {
			return nil, fmt.Errorf("refusing to replace non-owned socket path %q", path)
		}
		conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("unix socket %q already has a listener", path)
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) && !os.IsNotExist(dialErr) {
			return nil, fmt.Errorf("cannot verify stale Unix socket: %w", dialErr)
		}
		current, statErr := os.Lstat(path)
		if statErr == nil {
			if !os.SameFile(info, current) {
				return nil, errors.New("socket changed during stale listener check")
			}
			if err = os.Remove(path); err != nil {
				return nil, err
			}
		} else if !os.IsNotExist(statErr) {
			return nil, statErr
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}
