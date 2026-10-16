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

// Command agent_probe measures production APIs, retaining every wall-clock
// observation. Filesystem initialization and tool mutations are outside timed
// intervals; snapshot publication, restoration and denial fsyncs are inside.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	"seata.apache.org/seata-go/v2/pkg/agent/grpcserver"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rewind"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	seatalog "seata.apache.org/seata-go/v2/pkg/util/log"
)

type distribution struct {
	Count   int       `json:"count"`
	P50     float64   `json:"p50"`
	P99     float64   `json:"p99"`
	Min     float64   `json:"min"`
	Max     float64   `json:"max"`
	Samples []float64 `json:"samples"`
}

type report struct {
	Version  int               `json:"version"`
	Host     map[string]string `json:"host"`
	Workload struct {
		Files     int `json:"files"`
		FileBytes int `json:"file_bytes"`
		Dirs      int `json:"dirs"`
		WFGNodes  int `json:"wfg_nodes"`
		WFGEdges  int `json:"wfg_edges"`
	} `json:"workload"`
	Metrics map[string]distribution `json:"metrics"`
}

func summarize(samples []float64) distribution {
	ordered := append([]float64(nil), samples...)
	sort.Float64s(ordered)
	quantile := func(q float64) float64 { return ordered[int(math.Ceil(q*float64(len(ordered))))-1] }
	return distribution{len(samples), quantile(.50), quantile(.99), ordered[0], ordered[len(ordered)-1], samples}
}

func measure(ctx context.Context, count int, unit time.Duration, fn func(int) error) (distribution, error) {
	samples := make([]float64, 0, count)
	for index := 0; index < count; index++ {
		if err := ctx.Err(); err != nil {
			return distribution{}, err
		}
		started := time.Now()
		err := fn(index)
		elapsed := time.Since(started)
		if err != nil {
			return distribution{}, err
		}
		samples = append(samples, float64(elapsed)/float64(unit))
	}
	return summarize(samples), nil
}

type localRuntime struct {
	store       *store.Store
	coordinator *coordinator.Coordinator
	client      pb.AgentTransactionServiceClient
	closers     []func()
}

func (r *localRuntime) close() {
	for index := len(r.closers) - 1; index >= 0; index-- {
		r.closers[index]()
	}
}

func startRuntime(ctx context.Context, root string) (result *localRuntime, err error) {
	r := &localRuntime{}
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return nil, err
	}
	r.store, err = store.Open(filepath.Join(root, "probe.db"), key)
	if err != nil {
		return nil, err
	}
	r.closers = append(r.closers, func() { _ = r.store.Close() })
	engine, err := tc.NewEngine(r.store, tc.Options{Address: "probe", RecoveryInterval: time.Hour, CallbackTimeout: time.Second})
	if err != nil {
		return nil, err
	}
	r.closers = append(r.closers, func() { _ = engine.Close() })
	router, err := rm.NewRouterRM(r.store, engine, rm.NewCallbackDispatcher(time.Second), nil, filepath.Join(root, "coordinator-shadow"))
	if err != nil {
		return nil, err
	}
	guard, err := policy.NewEngine(r.store)
	if err != nil {
		return nil, err
	}
	r.coordinator, err = coordinator.New(r.store, engine, router, guard, coordinator.Options{DefaultTimeout: 10 * time.Minute, LeaseSweepInterval: time.Hour})
	if err != nil {
		return nil, err
	}
	r.closers = append(r.closers, func() { _ = r.coordinator.Close() })
	socket := filepath.Join(root, "probe.sock")
	listener, err := grpcserver.ListenUnix(socket)
	if err != nil {
		return nil, err
	}
	server := grpc.NewServer()
	pb.RegisterAgentTransactionServiceServer(server, grpcserver.New(r.coordinator))
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	r.closers = append(r.closers, func() { server.Stop(); _ = listener.Close(); <-done })
	dialContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	connection, err := grpc.DialContext(dialContext, "unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		return nil, err
	}
	r.closers = append(r.closers, func() { _ = connection.Close() })
	r.client = pb.NewAgentTransactionServiceClient(connection)
	return r, nil
}

func syncWrite(path string, payload []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err = file.Write(payload); err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func collect(ctx context.Context, root string, count int, diagnostics io.Writer) (*report, error) {
	r, err := startRuntime(ctx, root)
	if err != nil {
		return nil, err
	}
	defer r.close()
	result := &report{Version: 1, Host: map[string]string{"go_version": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH}, Metrics: map[string]distribution{}}
	result.Workload.Files, result.Workload.FileBytes, result.Workload.Dirs = 6, 4096, 3
	result.Workload.WFGNodes, result.Workload.WFGEdges = 32, 32
	add := func(name string, n int, unit time.Duration, fn func(int) error) error {
		fmt.Fprintf(diagnostics, "measuring %s (%d samples)\n", name, n)
		metric, err := measure(ctx, n, unit, fn)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		result.Metrics[name] = metric
		return nil
	}
	// Keep this before all transaction writes: IPC read cost has an explicit
	// empty-store workload, rather than a varying growing result payload.
	list := func(int) error {
		response, err := r.client.ListTransactions(ctx, &pb.ListTransactionsRequest{})
		if err == nil && len(response.Transactions) != 0 {
			return errors.New("UDS read fixture is not empty")
		}
		return err
	}
	for warmup := 0; warmup < 10; warmup++ {
		if err := list(0); err != nil {
			return nil, err
		}
	}
	if err = add("uds_list_us", count*10, time.Microsecond, list); err != nil {
		return nil, err
	}
	if err = add("uds_begin_commit_us", count, time.Microsecond, func(int) error {
		begin, err := r.client.BeginTransaction(ctx, &pb.BeginTransactionRequest{SessionId: "probe-ipc", TimeoutMs: 600000})
		if err != nil {
			return err
		}
		committed, err := r.client.CommitTransaction(ctx, &pb.CommitTransactionRequest{Xid: begin.Xid})
		if err == nil && !committed.Committed {
			return errors.New("UDS transaction did not commit")
		}
		return err
	}); err != nil {
		return nil, err
	}

	workspace := filepath.Join(root, "workspace")
	originals := map[string][]byte{}
	for index := 0; index < 6; index++ {
		path := filepath.Join(workspace, fmt.Sprintf("dir-%d", index/2), fmt.Sprintf("file-%d.txt", index))
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		line := []byte(fmt.Sprintf("probe source file %d: durable snapshot data\n", index))
		payload := bytes.Repeat(line, 4096/len(line)+1)[:4096]
		if err = syncWrite(path, payload); err != nil {
			return nil, err
		}
		originals[path] = payload
	}
	if err = add("git_capture_cold_ms", count, time.Millisecond, func(index int) error {
		handler := rm.NewSandboxCoWHandler(filepath.Join(root, "cold", fmt.Sprint(index)))
		_, files, err := handler.CaptureSnapshot(ctx, "probe", 0, workspace)
		if err == nil && len(files) != 6 {
			return errors.New("cold snapshot did not capture six files")
		}
		return err
	}); err != nil {
		return nil, err
	}
	warm := rm.NewSandboxCoWHandler(filepath.Join(root, "warm"))
	hash, files, err := warm.CaptureSnapshot(ctx, "probe", 0, workspace)
	if err != nil {
		return nil, err
	}
	if err = add("git_capture_warm_ms", count, time.Millisecond, func(index int) error {
		_, _, err := warm.CaptureSnapshot(ctx, "probe", int32(index+1), workspace)
		return err
	}); err != nil {
		return nil, err
	}

	fmt.Fprintf(diagnostics, "measuring git_restore_ms (%d samples; mutations outside timer)\n", count)
	restored := make([]float64, 0, count)
	changed, deleted, added := filepath.Join(workspace, "dir-0/file-0.txt"), filepath.Join(workspace, "dir-0/file-1.txt"), filepath.Join(workspace, "untracked.txt")
	for index := 0; index < count; index++ {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if err = syncWrite(changed, bytes.Repeat([]byte("changed\n"), 512)); err != nil {
			return nil, err
		}
		if err = os.Remove(deleted); err != nil {
			return nil, err
		}
		if err = syncWrite(added, []byte("untracked side effect")); err != nil {
			return nil, err
		}
		started := time.Now()
		err = warm.RestoreSnapshot(ctx, "probe", 0, workspace, hash, files)
		elapsed := time.Since(started)
		if err != nil {
			return nil, err
		}
		for path, expected := range originals {
			actual, readErr := os.ReadFile(path)
			if readErr != nil || !bytes.Equal(actual, expected) {
				return nil, fmt.Errorf("restore verification failed for %s: %v", path, readErr)
			}
		}
		if _, err := os.Lstat(added); !os.IsNotExist(err) {
			return nil, errors.New("restore retained untracked file")
		}
		restored = append(restored, float64(elapsed)/float64(time.Millisecond))
	}
	result.Metrics["git_restore_ms"] = summarize(restored)
	breaker := rewind.NewTrajectoryLoopBreaker(r.store)
	args := `{"path":"/work/releases/../release.sh","command":"python  validate.py --mode safe","attempt":1}`
	readTransaction, err := r.coordinator.BeginTransaction(ctx, &pb.BeginTransactionRequest{SessionId: "probe-loop-read"})
	if err != nil {
		return nil, err
	}
	if err = add("loop_check_us", count*10, time.Microsecond, func(int) error {
		check, err := breaker.Check("probe-loop-read", readTransaction.Xid, "read-check", "validate", args)
		if err == nil && check.Blocked {
			return errors.New("read-only loop check unexpectedly blocked")
		}
		return err
	}); err != nil {
		return nil, err
	}
	if _, err = r.coordinator.RollbackTransaction(ctx, &pb.RollbackTransactionRequest{Xid: readTransaction.Xid}); err != nil {
		return nil, err
	}

	denialCount := count
	if denialCount > 20 {
		denialCount = 20
	}
	fmt.Fprintf(diagnostics, "measuring loop_durable_denial_ms (%d first denials; setup outside timer)\n", denialCount)
	denials := make([]float64, 0, denialCount)
	for index := 0; index < denialCount; index++ {
		session := fmt.Sprintf("probe-loop-denial-%d", index)
		failed, err := r.coordinator.BeginTransaction(ctx, &pb.BeginTransactionRequest{SessionId: session})
		if err != nil {
			return nil, err
		}
		if err = breaker.RecordFailure(session, failed.Xid, "validate", args, "benchmark validation failure"); err != nil {
			return nil, err
		}
		rolled, err := r.coordinator.RollbackTransaction(ctx, &pb.RollbackTransactionRequest{Xid: failed.Xid})
		if err != nil {
			return nil, err
		}
		if !rolled.RolledBack {
			return nil, errors.New("failed-loop setup did not durably roll back")
		}
		current, err := r.coordinator.BeginTransaction(ctx, &pb.BeginTransactionRequest{SessionId: session})
		if err != nil {
			return nil, err
		}
		started := time.Now()
		check, err := breaker.Check(session, current.Xid, "first-denial", "validate", args)
		elapsed := time.Since(started)
		if err != nil {
			return nil, err
		}
		if !check.Blocked || check.HitCount != 1 || check.Aborted || check.OriginalXID != failed.Xid {
			return nil, errors.New("loop denial is not a first durable failure match")
		}
		denials = append(denials, float64(elapsed)/float64(time.Millisecond))
		if _, err = r.coordinator.RollbackTransaction(ctx, &pb.RollbackTransactionRequest{Xid: current.Xid}); err != nil {
			return nil, err
		}
	}
	result.Metrics["loop_durable_denial_ms"] = summarize(denials)
	edges := make([]tc.WaitForEdge, 32)
	for index := range edges {
		edges[index] = tc.WaitForEdge{FromXID: fmt.Sprintf("tx-%02d", index), ToXID: fmt.Sprintf("tx-%02d", (index+1)%32), LockKey: fmt.Sprintf("lock-%d", index), Kind: "holder"}
	}
	if err = add("deadlock_dfs_us", count*10, time.Microsecond, func(int) error {
		if cycle := tc.DetectDeadlockCycle(edges, "tx-00"); len(cycle) != len(edges) {
			return errors.New("production DFS did not find the 32-node cycle")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return result, nil
}

func writeOutput(path string, payload []byte) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("output must be a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".agent-probe-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(payload)
	}
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}
	if err = os.Rename(file.Name(), path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func run(arguments []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("agent_probe", flag.ContinueOnError)
	flags.SetOutput(stderr)
	count := flags.Int("samples", 100, "durable-operation samples (read-only and DFS use 10x; denials cap at 20)")
	output := flags.String("output", "", "optional path for the same raw JSON result (mode 0600)")
	if err := flags.Parse(arguments); err != nil {
		return 2
	}
	if *count < 1 || *count > 10000 || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "samples must be 1..10000; no positional arguments are accepted")
		return 2
	}
	if *output != "" {
		absolute, err := filepath.Abs(*output)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		*output = absolute
	}
	root, err := os.MkdirTemp("/tmp", "seata-agent-probe-")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer os.RemoveAll(root)
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	previousCWD, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	previousHome, hadHome := os.LookupEnv("HOME")
	defer func() {
		_ = os.Chdir(previousCWD)
		if hadHome {
			_ = os.Setenv("HOME", previousHome)
		} else {
			_ = os.Unsetenv("HOME")
		}
	}()
	for _, directory := range []string{"home", "working"} {
		if err = os.Mkdir(filepath.Join(root, directory), 0700); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if err = os.Setenv("HOME", filepath.Join(root, "home")); err == nil {
		err = os.Chdir(filepath.Join(root, "working"))
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	seatalog.Init()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, deadline := context.WithTimeout(ctx, 15*time.Minute)
	defer deadline()
	result, err := collect(ctx, root, *count, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "agent_probe:", err)
		return 1
	}
	payload, err := json.MarshalIndent(result, "", "  ")
	if err == nil {
		payload = append(payload, '\n')
	}
	if err == nil && *output != "" {
		err = writeOutput(*output, payload)
	}
	if err == nil {
		_, err = stdout.Write(payload)
	}
	if err != nil {
		fmt.Fprintln(stderr, "agent_probe:", err)
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
