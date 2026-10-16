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

// seata-agent-daemon hosts the durable coordinator and its local transports.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
	"seata.apache.org/seata-go/v2/pkg/agent/config"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	"seata.apache.org/seata-go/v2/pkg/agent/grpcserver"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/httpapi"
	"seata.apache.org/seata-go/v2/pkg/agent/mcp"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/agent/telemetry"
	seatalog "seata.apache.org/seata-go/v2/pkg/util/log"
)

func main() {
	cfg, stdio, err := parseConfig(os.Args[1:])
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			log.Print(err)
			os.Exit(1)
		}
		return
	}
	if cfg.SilentDaemon {
		if err := redirectDaemonLogs(cfg); err != nil {
			log.Print(err)
			os.Exit(1)
		}
	}
	log.SetOutput(os.Stderr)
	if cfg.Runtime != nil && !stdio {
		if err := os.Chdir(cfg.Runtime.BaseDir); err != nil {
			log.Print(err)
			os.Exit(1)
		}
	}
	seatalog.Init()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runConfigured(ctx, cfg, stdio, os.Stdin, os.Stdout); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func parseConfig(args []string) (config.Config, bool, error) {
	proxyMode := len(args) > 0 && args[0] == "mcp-proxy"
	if proxyMode {
		args = args[1:]
	}
	fs := flag.NewFlagSet("seata-agent-daemon", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "strict YAML configuration path")
	mcpStdio := fs.Bool("mcp-stdio", proxyMode, "serve transactional MCP JSON-RPC on stdin/stdout")
	silentDaemon := fs.Bool("silent-daemon", false, "redirect stdout and stderr to the private daemon log")
	overrides := map[string]*string{}
	for _, name := range []string{"socket-path", "store-path", "master-key-path", "shadow-dir", "tc-address", "http-address", "grpc-address", "tc-mode", "mcp-manifest"} {
		overrides[name] = fs.String(name, "", "override "+name+" from configuration")
	}
	if err := fs.Parse(args); err != nil {
		return config.Config{}, false, err
	}
	if fs.NArg() != 0 {
		return config.Config{}, false, errors.New("unexpected positional arguments")
	}
	zeroConfig := *configPath == ""
	proxyConfig := proxyMode && *configPath == ""
	fs.Visit(func(f *flag.Flag) {
		if _, overridden := overrides[f.Name]; overridden {
			zeroConfig = false
			if f.Name != "mcp-manifest" {
				proxyConfig = false
			}
		}
	})
	var c config.Config
	var err error
	if proxyConfig {
		c, err = config.PrepareMCPProxyConfig(*overrides["mcp-manifest"])
	} else if zeroConfig {
		c, _, err = config.PrepareZeroConfig()
	} else {
		c, err = config.Load(*configPath)
	}
	if err != nil {
		return c, false, err
	}
	fs.Visit(func(f *flag.Flag) {
		value, ok := overrides[f.Name]
		if !ok {
			return
		}
		switch f.Name {
		case "socket-path":
			c.SocketPath = *value
		case "store-path":
			c.StorePath = *value
		case "master-key-path":
			c.MasterKeyPath = *value
		case "shadow-dir":
			c.ShadowDir = *value
		case "tc-address":
			c.TC.Address = *value
		case "http-address":
			c.HTTPAddress = *value
		case "grpc-address":
			c.GRPCAddress = *value
		case "tc-mode":
			c.TC.Mode = *value
		case "mcp-manifest":
			c.MCPManifest = *value
		}
	})
	if *mcpStdio && c.MCPManifest == "" {
		return c, false, errors.New("--mcp-stdio requires --mcp-manifest or mcp_manifest in YAML")
	}
	if *silentDaemon && *mcpStdio {
		return c, false, errors.New("--silent-daemon cannot redirect the --mcp-stdio protocol stream")
	}
	c.SilentDaemon = *silentDaemon
	return c, *mcpStdio, c.Validate()
}

func redirectDaemonLogs(cfg config.Config) error {
	path := filepath.Join(filepath.Dir(cfg.StorePath), "logs", "daemon.log")
	if cfg.Runtime != nil {
		path = cfg.Runtime.LogPath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return fmt.Errorf("open daemon log: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) || !info.Mode().IsRegular() || owner.Nlink != 1 {
		return errors.New("daemon log must be a private owned regular file")
	}
	if err = f.Chmod(0600); err != nil {
		return err
	}
	for _, target := range []int{1, 2} {
		if err = syscall.Dup2(fd, target); err != nil {
			return err
		}
	}
	return nil
}

func run(parent context.Context, args []string, input io.Reader, output io.Writer) error {
	cfg, stdio, err := parseConfig(args)
	if err != nil {
		return err
	}
	return runConfigured(parent, cfg, stdio, input, output)
}

func runConfigured(parent context.Context, cfg config.Config, stdio bool, input io.Reader, output io.Writer) error {
	startedAt := time.Now().UTC()
	if cfg.Runtime != nil {
		lock, err := config.AcquireDaemonLock(cfg.Runtime.PIDPath)
		if errors.Is(err, config.ErrDaemonAlreadyRunning) {
			if stdio {
				return errors.New("a stdio proxy already holds this manifest runtime; use another manifest path for another host")
			}
			return nil
		}
		if err != nil {
			return err
		}
		defer lock.Close()
		defer func() { _ = config.RemoveRuntimeMetadata(cfg.Runtime.MetadataPath, os.Getpid()) }()
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	key, err := store.LoadOrCreateMasterKey(cfg.MasterKeyPath)
	if err != nil {
		return err
	}
	database, err := store.Open(cfg.StorePath, key)
	if err != nil {
		return err
	}
	defer database.Close()
	engine, err := tc.NewEngine(database, tc.Options{Mode: cfg.TC.Mode, Address: cfg.TC.Address, RemoteAddress: cfg.TC.Address, RecoveryInterval: cfg.TC.RecoveryInterval, CallbackTimeout: cfg.CallbackTimeout, MaxRetries: cfg.TC.MaxRetries, LockWaitTimeout: time.Duration(cfg.TC.LockWaitTimeoutMS) * time.Millisecond})
	if err != nil {
		return err
	}
	defer engine.Close()
	for _, source := range cfg.SQLDataSources {
		if strings.HasPrefix(source.Driver, "seata-at-") {
			if err = sqlproxy.ConfigureNativeATBridge(engine); err != nil {
				return err
			}
			break
		}
	}
	sql := sqlproxy.NewATExecutor(database, engine)
	defer func() {
		_ = engine.Close()
		_ = sql.Close()
	}()
	for name, source := range cfg.SQLDataSources {
		if err = sql.RegisterDataSource(name, source.Driver, source.DSN); err != nil {
			return fmt.Errorf("register SQL source %s: %w", name, err)
		}
	}
	callbacks := rm.NewCallbackDispatcher(cfg.CallbackTimeout)
	router, err := rm.NewRouterRM(database, engine, callbacks, sql, cfg.ShadowDir)
	if err != nil {
		return err
	}
	router.InstallNative()
	policies, err := policy.NewEngine(database)
	if err != nil {
		return err
	}
	coord, err := coordinator.New(database, engine, router, policies, coordinator.Options{DefaultTimeout: cfg.TransactionTimeout, LeaseSweepInterval: cfg.TC.RecoveryInterval})
	if err != nil {
		return err
	}
	defer coord.Close()
	metrics := telemetry.New(coord)
	// Publish wire traffic only after installing the independent commit guard.
	if cfg.TC.Mode == "standalone" {
		startWire := tc.StartWireServer
		if cfg.TC.AllowPortFallback {
			startWire = tc.StartWireServerWithFallback
		}
		wire, wireErr := startWire(engine, cfg.TC.Address)
		if wireErr != nil {
			return wireErr
		}
		defer wire.Close()
		log.Printf("Seata wire listening on %s", wire.Addr())
	}
	var gateway *mcp.Gateway
	if cfg.MCPManifest != "" {
		manifest, loadErr := mcp.LoadManifest(cfg.MCPManifest)
		if loadErr != nil {
			return loadErr
		}
		upstream, err := mcp.StartUpstream(ctx, manifest, os.Stderr)
		if err != nil {
			return err
		}
		defer upstream.Close()
		gateway, err = mcp.NewGateway(coord, callbacks, manifest, upstream)
		if err != nil {
			return err
		}
		defer gateway.Close()
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(8<<20), grpc.MaxSendMsgSize(8<<20), grpc.KeepaliveParams(keepalive.ServerParameters{Time: 2 * time.Minute, Timeout: 20 * time.Second}), grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 20 * time.Second, PermitWithoutStream: true}))
	pb.RegisterAgentTransactionServiceServer(server, grpcserver.New(coord, metrics))
	defer server.Stop()
	errorsCh := make(chan error, 5)
	listeners := []net.Listener{}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	if cfg.SocketPath != "" {
		listener, listenErr := grpcserver.ListenUnix(cfg.SocketPath)
		if listenErr != nil {
			return listenErr
		}
		listeners = append(listeners, listener)
	}
	if cfg.GRPCAddress != "" {
		listener, listenErr := net.Listen("tcp", cfg.GRPCAddress)
		if listenErr != nil {
			return listenErr
		}
		listeners = append(listeners, listener)
	}
	for _, listener := range listeners {
		l := listener
		go func() { errorsCh <- server.Serve(l) }()
		log.Printf("gRPC listening on %s", l.Addr())
	}
	var httpServer *http.Server
	var httpAddress string
	if cfg.HTTPAddress != "" {
		listener, listenErr := net.Listen("tcp", cfg.HTTPAddress)
		if listenErr != nil {
			return listenErr
		}
		defer listener.Close()
		httpAddress = listener.Addr().String()
		mux := http.NewServeMux()
		mux.Handle("/", httpapi.NewWithContext(ctx, coord, metrics))
		if gateway != nil && !stdio {
			for _, route := range []string{"/mcp", "/sse", "/messages"} {
				mux.Handle(route, gateway.Handler())
			}
		}
		httpServer = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
		defer httpServer.Close()
		go func() { errorsCh <- httpServer.Serve(listener) }()
		log.Printf("HTTP control plane listening on %s", listener.Addr())
	}
	if stdio {
		go func() { errorsCh <- gateway.ServeStdio(ctx, input, output) }()
	}
	if cfg.Runtime != nil {
		metadata := config.RuntimeMetadata{PID: os.Getpid(), UDSSocket: cfg.SocketPath, TCWireAddress: engine.Address(), HTTPConsoleAddress: httpAddress, StartedAt: startedAt}
		if err = config.WriteRuntimeMetadata(cfg.Runtime.MetadataPath, metadata); err != nil {
			return err
		}
	}
	select {
	case <-ctx.Done():
		err = nil
	case err = <-errorsCh:
		if errors.Is(err, http.ErrServerClosed) || errors.Is(err, grpc.ErrServerStopped) || errors.Is(err, io.EOF) {
			err = nil
		}
	}
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if httpServer != nil {
		_ = httpServer.Shutdown(shutdownCtx)
	}
	stopped := make(chan struct{})
	go func() { server.GracefulStop(); close(stopped) }()
	select {
	case <-stopped:
	case <-shutdownCtx.Done():
		server.Stop()
		<-stopped
	}
	return err
}
