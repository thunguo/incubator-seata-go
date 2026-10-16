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

// seata-agent-ctl operates the local Seata-Agent HTTP control plane.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"
)

const defaultAddress = "http://127.0.0.1:18092"
const httpTimeout = 35 * time.Second
const maxResponseBytes = 8 << 20

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "seata-agent-ctl:", cleanCell(err.Error()))
		os.Exit(1)
	}
}

func usage(out io.Writer) {
	fmt.Fprintln(out, `Usage: seata-agent-ctl [--addr http://127.0.0.1:18092] <command>

  status
  list [--status ACTIVE|ROLLBACKED|AWAITING_APPROVAL|...]
  inspect <xid>
  top [--once] [--interval 2s]
  approve <xid> <branch_id> [--approver name] [--comment text]
  reject <xid> <branch_id> [--approver name] [--reason text]
  dlq list
  dlq replay <xid> <branch_id> [--args-json '{"resource_id":"corrected"}']
  mcp wrap --input client.json --output client.seata.json --manifest manifest.yaml [--timeout 30s]

Flags may appear before or after positional arguments. The approver defaults to
this OS user's name. Without --addr, private daemon runtime metadata supplies
the actual console port; the legacy 18092 origin remains the fallback.
Mutations are sent once and are never automatically retried.`)
}

// parseInterspersed preserves flag values while allowing the documented flags
// after positional XIDs and branch IDs. A bare -- ends option processing.
func parseInterspersed(flags *flag.FlagSet, args []string) error {
	options := make([]string, 0, len(args))
	positional := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			positional = append(positional, args[index+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}
		name := strings.TrimLeft(arg, "-")
		if equals := strings.IndexByte(name, '='); equals >= 0 {
			name = name[:equals]
		}
		option := flags.Lookup(name)
		if option == nil {
			return fmt.Errorf("unknown flag %q", arg)
		}
		options = append(options, arg)
		isBool := false
		if value, ok := option.Value.(interface{ IsBoolFlag() bool }); ok {
			isBool = value.IsBoolFlag()
		}
		if !strings.Contains(arg, "=") && !isBool {
			index++
			if index >= len(args) {
				return fmt.Errorf("flag --%s requires a value", name)
			}
			options = append(options, args[index])
		}
	}
	options = append(options, "--")
	options = append(options, positional...)
	return flags.Parse(options)
}

func defaultApprover() string {
	if current, err := user.Current(); err == nil && current.Username != "" {
		return current.Username
	}
	if name := os.Getenv("USER"); name != "" {
		return name
	}
	return "local-user"
}

type controlClient struct {
	base *url.URL
	http *http.Client
}

func newControlClient(address string) (*controlClient, error) {
	if !strings.Contains(address, "://") {
		address = "http://" + address
	}
	base, err := url.Parse(address)
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.Opaque != "" || base.Path != "" && base.Path != "/" || base.Scheme != "http" && base.Scheme != "https" {
		return nil, errors.New("--addr must be a loopback HTTP(S) origin without a path, credentials, query, or fragment")
	}
	host := base.Hostname()
	ip := net.ParseIP(host)
	if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("--addr must use localhost or a loopback IP address")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{Proxy: nil, ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 5 * time.Second}
	transport.DialContext = func(ctx context.Context, network, authority string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(authority)
		if err != nil {
			return nil, err
		}
		addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		var last error
		for _, address := range addresses {
			if !address.IP.IsLoopback() {
				continue
			}
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(address.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		if last == nil {
			last = errors.New("control-plane hostname did not resolve to loopback")
		}
		return nil, last
	}
	return &controlClient{base: base, http: &http.Client{Transport: transport, Timeout: httpTimeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (client *controlClient) request(ctx context.Context, method, path string, payload any) (json.RawMessage, error) {
	endpoint := *client.base
	relative, err := url.Parse(path)
	if err != nil {
		return nil, err
	}
	endpoint.Path = relative.Path
	endpoint.RawPath = relative.RawPath
	endpoint.RawQuery = relative.RawQuery
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(encoded)
	}
	requestCtx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, method, endpoint.String(), body)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.http.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if method == http.MethodPost {
			return nil, fmt.Errorf("request outcome may already be recorded; inspect status before trying again: %w", err)
		}
		return nil, err
	}
	defer response.Body.Close()
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(encoded) > maxResponseBytes {
		return nil, errors.New("control-plane response exceeds 8 MiB")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var apiError struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(encoded, &apiError)
		if apiError.Error == "" {
			apiError.Error = http.StatusText(response.StatusCode)
		}
		return nil, fmt.Errorf("HTTP %d: %s", response.StatusCode, cleanCell(apiError.Error))
	}
	if !json.Valid(encoded) {
		return nil, errors.New("control plane returned invalid JSON")
	}
	return encoded, nil
}

func printJSON(out io.Writer, value json.RawMessage) error {
	var formatted bytes.Buffer
	if err := json.Indent(&formatted, value, "", "  "); err != nil {
		return err
	}
	_, err := fmt.Fprintln(out, terminalBlock(formatted.String()))
	return err
}

type transaction struct {
	XID         string `json:"xid"`
	SessionID   string `json:"session_id"`
	Name        string `json:"tx_name"`
	Status      string `json:"status"`
	BranchCount int32  `json:"branch_count"`
}

func cleanCell(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, value)
}

func listTransactions(ctx context.Context, client *controlClient, out io.Writer, status string) error {
	path := "/api/v1/transactions"
	if status != "" {
		path += "?status=" + url.QueryEscape(strings.ToUpper(status))
	}
	data, err := client.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	var response struct {
		Transactions []transaction `json:"transactions"`
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return err
	}
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "XID	STATUS	BRANCHES	SESSION	NAME")
	for _, tx := range response.Transactions {
		fmt.Fprintf(writer, "%s\t%s\t%d\t%s\t%s\n", cleanCell(tx.XID), cleanCell(tx.Status), tx.BranchCount, cleanCell(tx.SessionID), cleanCell(tx.Name))
	}
	return writer.Flush()
}

func run(ctx context.Context, args []string, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("seata-agent-ctl", flag.ContinueOnError)
	flags.SetOutput(errOut)
	address := flags.String("addr", defaultAddress, "loopback control-plane origin")
	status := flags.String("status", "", "transaction status filter")
	once := flags.Bool("once", false, "print one top snapshot")
	interval := flags.Duration("interval", 2*time.Second, "top refresh interval")
	approver := flags.String("approver", defaultApprover(), "approval audit identity")
	comment := flags.String("comment", "", "approval comment")
	reason := flags.String("reason", "", "rejection reason")
	override := flags.String("args-json", "", "corrected Saga compensation JSON object")
	wrapInput := flags.String("input", "", "existing MCP client configuration")
	wrapOutput := flags.String("output", "", "wrapped MCP client configuration destination")
	wrapManifest := flags.String("manifest", "", "generated transactional MCP manifest destination")
	wrapTimeout := flags.Duration("timeout", 30*time.Second, "MCP discovery timeout")
	help := flags.Bool("help", false, "show help")
	shortHelp := flags.Bool("h", false, "show help")
	if err := parseInterspersed(flags, args); err != nil {
		return err
	}
	if *help || *shortHelp {
		usage(out)
		return nil
	}
	positional := flags.Args()
	if len(positional) == 0 {
		usage(errOut)
		return errors.New("a command is required")
	}
	command := positional[0]
	allowed := map[string]bool{"addr": true}
	switch command {
	case "status":
	case "list":
		allowed["status"] = true
	case "inspect":
	case "top":
		allowed["once"] = true
		allowed["interval"] = true
	case "approve":
		allowed["approver"] = true
		allowed["comment"] = true
	case "reject":
		allowed["approver"] = true
		allowed["comment"] = true
		allowed["reason"] = true
	case "dlq":
		if len(positional) > 1 && positional[1] == "replay" {
			allowed["args-json"] = true
		}
	case "mcp":
		delete(allowed, "addr")
		allowed["input"], allowed["output"], allowed["manifest"], allowed["timeout"] = true, true, true, true
	default:
		return fmt.Errorf("unknown command %q", command)
	}
	var flagErr error
	flags.Visit(func(value *flag.Flag) {
		if !allowed[value.Name] {
			flagErr = fmt.Errorf("--%s is not valid for %s", value.Name, command)
		}
	})
	if flagErr != nil {
		return flagErr
	}
	if command == "mcp" {
		if len(positional) != 2 || positional[1] != "wrap" {
			return errors.New("use mcp wrap --input <client.json> --output <wrapped.json> --manifest <manifest.yaml>")
		}
		return wrapMCPConfig(ctx, out, *wrapInput, *wrapOutput, *wrapManifest, *wrapTimeout)
	}
	explicitAddress := false
	flags.Visit(func(value *flag.Flag) { explicitAddress = explicitAddress || value.Name == "addr" })
	if !explicitAddress {
		discovered, err := discoverControlAddress()
		if err != nil {
			return err
		}
		*address = discovered
	}
	client, err := newControlClient(*address)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()
	switch command {
	case "status":
		if len(positional) != 1 {
			return errors.New("status takes no positional arguments")
		}
		value, err := client.request(ctx, http.MethodGet, "/api/v1/health", nil)
		if err != nil {
			return err
		}
		return printJSON(out, value)
	case "list":
		if len(positional) != 1 {
			return errors.New("list takes no positional arguments")
		}
		return listTransactions(ctx, client, out, *status)
	case "inspect":
		if len(positional) != 2 || strings.TrimSpace(positional[1]) == "" {
			return errors.New("inspect requires <xid>")
		}
		return inspectTransaction(ctx, client, out, positional[1])
	case "top":
		if len(positional) != 1 {
			return errors.New("top takes no positional arguments")
		}
		if *interval < 500*time.Millisecond || *interval > time.Hour {
			return errors.New("--interval must be between 500ms and 1h")
		}
		for {
			if terminalWriter(out) {
				fmt.Fprint(out, "\033[2J\033[H")
			}
			health, err := client.request(ctx, http.MethodGet, "/api/v1/health", nil)
			if err != nil {
				return err
			}
			var state struct {
				Status  string `json:"status"`
				Mode    string `json:"tc_mode"`
				Address string `json:"tc_addr"`
			}
			if err := json.Unmarshal(health, &state); err != nil {
				return err
			}
			fmt.Fprintf(out, "Seata Agent · %s · %s · %s · %s\n", time.Now().Format(time.RFC3339), cleanCell(state.Status), cleanCell(state.Mode), cleanCell(state.Address))
			if err := listTransactions(ctx, client, out, ""); err != nil {
				return err
			}
			if *once {
				return nil
			}
			timer := time.NewTimer(*interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	case "approve", "reject":
		if len(positional) != 3 {
			return fmt.Errorf("%s requires <xid> <branch_id>", command)
		}
		branchID, err := strconv.ParseInt(positional[2], 10, 64)
		if err != nil || branchID <= 0 {
			return errors.New("branch_id must be a positive integer")
		}
		if strings.TrimSpace(*approver) == "" {
			return errors.New("--approver must not be empty")
		}
		if *reason != "" && *comment != "" {
			return errors.New("use either --reason or --comment")
		}
		text := *comment
		if *reason != "" {
			text = *reason
		}
		value, err := client.request(ctx, http.MethodPost, "/api/v1/approvals/resolve", map[string]any{"xid": positional[1], "branch_id": branchID, "approved": command == "approve", "approver": strings.TrimSpace(*approver), "comment": text})
		if err != nil {
			return err
		}
		return printJSON(out, value)
	case "dlq":
		if len(positional) == 2 && positional[1] == "list" {
			value, err := client.request(ctx, http.MethodGet, "/api/v1/dlq", nil)
			if err != nil {
				return err
			}
			var response struct {
				Branches []struct {
					XID       string `json:"xid"`
					BranchID  int64  `json:"branch_id"`
					Operation string `json:"operation"`
					Retries   int    `json:"retry_count"`
					LastError string `json:"last_error"`
				} `json:"branches"`
			}
			if err := json.Unmarshal(value, &response); err != nil {
				return err
			}
			writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(writer, "XID	BRANCH	OPERATION	RETRIES	LAST ERROR")
			for _, branch := range response.Branches {
				fmt.Fprintf(writer, "%s\t%d\t%s\t%d\t%s\n", cleanCell(branch.XID), branch.BranchID, cleanCell(branch.Operation), branch.Retries, cleanCell(branch.LastError))
			}
			return writer.Flush()
		}
		if len(positional) != 4 || positional[1] != "replay" {
			return errors.New("use dlq list or dlq replay <xid> <branch_id>")
		}
		branchID, err := strconv.ParseInt(positional[3], 10, 64)
		if err != nil || branchID <= 0 {
			return errors.New("branch_id must be a positive integer")
		}
		if *override != "" {
			var object map[string]json.RawMessage
			if err := json.Unmarshal([]byte(*override), &object); err != nil || object == nil {
				return errors.New("--args-json must be a JSON object")
			}
		}
		value, err := client.request(ctx, http.MethodPost, "/api/v1/dlq/replay", map[string]any{"xid": positional[2], "branch_id": branchID, "override_compensate_args_json": *override})
		if err != nil {
			return err
		}
		return printJSON(out, value)
	}
	return errors.New("unsupported command")
}
