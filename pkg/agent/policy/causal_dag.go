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

package policy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

const (
	TaintConfidential        = "TAINT_CONFIDENTIAL"
	TaintUntrustedExternal   = "TAINT_UNTRUSTED_EXT"
	TaintUnverifiedCode      = "TAINT_UNVERIFIED_CODE"
	BucketCausalGraphs       = "agent_causal_taint_graphs"
	maxCausalJSONBytes       = 1 << 20
	maxCausalNodes           = 1024
	maxCausalEdges           = 8192
	maxCausalFragments       = 16384
	maxCausalFragmentOrigins = 65536
	maxCausalFiles           = 2048
	maxCausalFileBytes       = 64 << 20
	maxCausalWorkspaceBytes  = 128 << 20
)

// CausalTaintNode describes evidence without retaining tool arguments or output.
type CausalTaintNode struct {
	BranchID     int64    `json:"branch_id"`
	ToolName     string   `json:"tool_name"`
	InputTaints  []string `json:"input_taints,omitempty"`
	OutputTaints []string `json:"output_taints,omitempty"`
	ResultSHA256 string   `json:"result_sha256"`
	ArgsSHA256   string   `json:"args_sha256"`
	SourceTaints []string `json:"source_taints,omitempty"`
}

type CausalTaintEdge struct {
	FromBranchID int64    `json:"from_branch_id"`
	ToBranchID   int64    `json:"to_branch_id"`
	Kind         string   `json:"kind"`
	Path         string   `json:"path,omitempty"`
	Taints       []string `json:"taints"`
}

type CausalFileTaint struct {
	Path     string   `json:"path"`
	SHA256   string   `json:"sha256"`
	BranchID int64    `json:"branch_id"`
	Taints   []string `json:"taints"`
}

// CausalTaintDAG is a redacted inspection view. HMAC fragment indexes and their
// random per-transaction key are private and encrypted in the durable record.
type CausalTaintDAG struct {
	XID         string            `json:"xid"`
	SessionID   string            `json:"session_id"`
	Nodes       []CausalTaintNode `json:"nodes"`
	Edges       []CausalTaintEdge `json:"edges"`
	FileTaints  []CausalFileTaint `json:"file_taints"`
	Invalidated bool              `json:"invalidated"`
}

type causalOrigin struct {
	BranchID int64    `json:"branch_id"`
	Taints   []string `json:"taints"`
}
type causalState struct {
	Graph       CausalTaintDAG              `json:"graph"`
	FragmentKey []byte                      `json:"fragment_key"`
	Fragments   map[string][]causalOrigin   `json:"fragments"`
	Files       map[string]CausalFileTaint  `json:"files"`
	Baselines   map[int64]map[string]string `json:"baselines"`
}
type encryptedCausalState struct {
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
}

func canonicalSecurityTaints(tags []string) []string {
	var canonical []string
	for _, tag := range tags {
		switch strings.ToUpper(strings.TrimSpace(tag)) {
		case "CONFIDENTIAL_DATA", "CONFIDENTIAL", TaintConfidential:
			canonical = append(canonical, TaintConfidential)
		case "UNTRUSTED_EXT", "UNTRUSTED_EXTERNAL", TaintUntrustedExternal:
			canonical = append(canonical, TaintUntrustedExternal)
		case "UNVERIFIED_CODE", TaintUnverifiedCode:
			canonical = append(canonical, TaintUnverifiedCode)
		}
	}
	return uniqueTags(canonical)
}

func newCausalState(xid, session string) (*causalState, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &causalState{Graph: CausalTaintDAG{XID: xid, SessionID: session, Nodes: []CausalTaintNode{}, Edges: []CausalTaintEdge{}, FileTaints: []CausalFileTaint{}}, FragmentKey: key, Fragments: make(map[string][]causalOrigin), Files: make(map[string]CausalFileTaint), Baselines: make(map[int64]map[string]string)}, nil
}

func (e *Engine) decodeCausalState(encrypted *encryptedCausalState) (*causalState, error) {
	plain, err := e.store.DecryptPayload(encrypted.Ciphertext, encrypted.Nonce)
	if err != nil {
		return nil, err
	}
	var state causalState
	if err := json.Unmarshal(plain, &state); err != nil {
		return nil, err
	}
	if len(state.FragmentKey) != 32 || state.Fragments == nil || state.Files == nil || state.Baselines == nil {
		return nil, errors.New("invalid durable causal graph")
	}
	return &state, nil
}

func (e *Engine) causalStateTx(tx *bolt.Tx, xid, session string) (*causalState, error) {
	if _, err := tx.CreateBucketIfNotExists([]byte(BucketCausalGraphs)); err != nil {
		return nil, err
	}
	var encrypted encryptedCausalState
	err := store.GetJSONTx(tx, BucketCausalGraphs, xid, &encrypted)
	if errors.Is(err, store.ErrNotFound) {
		return newCausalState(xid, session)
	}
	if err != nil {
		return nil, err
	}
	state, err := e.decodeCausalState(&encrypted)
	if err == nil && (state.Graph.XID != xid || state.Graph.SessionID != session) {
		return nil, errors.New("causal graph ownership mismatch")
	}
	return state, err
}

func (e *Engine) saveCausalStateTx(tx *bolt.Tx, state *causalState) error {
	state.Graph.FileTaints = state.Graph.FileTaints[:0]
	for _, file := range state.Files {
		state.Graph.FileTaints = append(state.Graph.FileTaints, file)
	}
	sort.Slice(state.Graph.FileTaints, func(i, j int) bool { return state.Graph.FileTaints[i].Path < state.Graph.FileTaints[j].Path })
	plain, err := json.Marshal(state)
	if err != nil {
		return err
	}
	ciphertext, nonce, err := e.store.EncryptPayload(plain)
	if err != nil {
		return err
	}
	return store.PutJSONTx(tx, BucketCausalGraphs, state.Graph.XID, &encryptedCausalState{Ciphertext: ciphertext, Nonce: nonce})
}

func (e *Engine) loadCausalState(xid string) (*causalState, error) {
	var encrypted encryptedCausalState
	err := e.store.GetJSON(BucketCausalGraphs, xid, &encrypted)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state, err := e.decodeCausalState(&encrypted)
	if err != nil {
		return nil, err
	}
	var producer producingTransaction
	if err := e.store.GetJSON(store.BucketGlobalSessions, xid, &producer); err != nil {
		return nil, err
	}
	if producer.rolledBack() {
		state.Graph.Invalidated = true
	}
	return state, nil
}

// CausalGraph returns only audit nodes, edges and physical file provenance.
func (e *Engine) CausalGraph(xid string) (*CausalTaintDAG, error) {
	if xid == "" {
		return nil, errors.New("causal inspection requires XID")
	}
	state, err := e.loadCausalState(xid)
	if err != nil {
		return nil, err
	}
	if state == nil {
		return &CausalTaintDAG{XID: xid, Nodes: []CausalTaintNode{}, Edges: []CausalTaintEdge{}, FileTaints: []CausalFileTaint{}}, nil
	}
	return &state.Graph, nil
}

// PrepareCausalBranch fingerprints workspace files before a CoW tool receives
// permission to run. It does not alter the client's request or RPC fingerprint.
func (e *Engine) PrepareCausalBranch(ctx context.Context, record *store.BranchControlRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if record == nil {
		return errors.New("causal preparation requires branch")
	}
	if record.Level != taxonomy.L2SandboxCoW {
		return nil
	}
	if record.Request == nil || record.Request.WorkspaceDir == "" {
		return errors.New("causal workspace preparation requires workspace directory")
	}
	before, err := snapshotCausalWorkspace(ctx, record.Request.WorkspaceDir)
	if err != nil {
		return err
	}
	return e.store.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var session store.AgentTxSession
		if err := store.GetJSONTx(tx, store.BucketAgentSessions, record.XID, &session); err != nil {
			return err
		}
		if session.SessionID != record.SessionID {
			return errors.New("causal branch session mismatch")
		}
		current, err := branchTx(tx, record.XID, record.BranchID)
		if err != nil {
			return err
		}
		if current.Level != taxonomy.L2SandboxCoW || current.SessionID != record.SessionID || current.Status != taxonomy.StatusTrying {
			return errors.New("causal baseline requires an executing CoW branch")
		}
		producer, err := producerTx(tx, record.XID)
		if err != nil {
			return err
		}
		if producer.Decision != "" {
			return errors.New("causal preparation requires undecided transaction")
		}
		state, err := e.causalStateTx(tx, record.XID, record.SessionID)
		if err != nil {
			return err
		}
		if state.Graph.Invalidated {
			return errors.New("causal graph has been invalidated")
		}
		if _, exists := state.Baselines[record.BranchID]; exists {
			return nil
		}
		if len(state.Baselines) >= maxCausalNodes {
			return errors.New("too many pending causal workspace baselines")
		}
		state.Baselines[record.BranchID] = before
		return e.saveCausalStateTx(tx, state)
	})
}

func canonicalCausalPath(path, workspace string) (string, error) {
	if !filepath.IsAbs(path) && workspace != "" {
		path = filepath.Join(workspace, path)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(absolute)
}

func causalFileHash(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !before.Mode().IsRegular() {
		return "", errors.New("causal artifact must be a physical regular file")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return "", errors.New("causal artifact changed while opening")
	}
	if info.Size() > maxCausalFileBytes {
		return "", errors.New("causal artifact exceeds file size limit")
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(contextReader{ctx: ctx, reader: file}, maxCausalFileBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxCausalFileBytes {
		return "", errors.New("causal artifact exceeds file size limit")
	}
	after, err := file.Stat()
	if err != nil {
		return "", err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !current.Mode().IsRegular() || !os.SameFile(info, current) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) || after.Size() != current.Size() || !after.ModTime().Equal(current.ModTime()) {
		return "", errors.New("causal artifact changed while hashing")
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func snapshotCausalWorkspace(ctx context.Context, workspace string) (map[string]string, error) {
	root, err := canonicalCausalPath(workspace, "")
	if err != nil {
		return nil, err
	}
	files := make(map[string]string)
	var totalBytes int64
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		physical, err := canonicalCausalPath(path, "")
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		relative, err := filepath.Rel(root, physical)
		if err != nil {
			return err
		}
		if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return nil
		}
		info, err := os.Stat(physical)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if _, already := files[physical]; already {
			return nil
		}
		totalBytes += info.Size()
		if totalBytes > maxCausalWorkspaceBytes {
			return errors.New("causal workspace exceeds total byte limit")
		}
		hash, err := causalFileHash(ctx, physical)
		if err != nil {
			return err
		}
		files[physical] = hash
		if len(files) > maxCausalFiles {
			return errors.New("causal workspace exceeds file count limit")
		}
		return nil
	})
	return files, err
}

func causalJSONStrings(text string) ([]string, error) {
	if text == "" {
		text = "{}"
	}
	if len(text) > maxCausalJSONBytes {
		return nil, errors.New("causal JSON exceeds size limit")
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("causal JSON contains trailing content")
	}
	var stringsFound []string
	nodes := 0
	var walk func(any, int) error
	walk = func(value any, depth int) error {
		nodes++
		if depth > 128 || nodes > 65536 {
			return errors.New("causal JSON exceeds structural limit")
		}
		switch current := value.(type) {
		case string:
			if !utf8.ValidString(current) {
				return errors.New("invalid causal UTF-8 string")
			}
			stringsFound = append(stringsFound, current)
		case []any:
			for _, child := range current {
				if err := walk(child, depth+1); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, child := range current {
				if err := walk(child, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(value, 0); err != nil {
		return nil, err
	}
	return stringsFound, nil
}

func causalFragmentKeys(ctx context.Context, values []string, key []byte) (map[string]bool, error) {
	result := make(map[string]bool)
	for _, value := range values {
		runes := []rune(value)
		for i := 0; i+8 <= len(runes); i++ {
			if i&255 == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			hash := hmac.New(sha256.New, key)
			_, _ = hash.Write([]byte(string(runes[i : i+8])))
			result[hex.EncodeToString(hash.Sum(nil))] = true
			if len(result) > maxCausalFragments {
				return nil, errors.New("causal fragment budget exceeded")
			}
		}
	}
	return result, nil
}

func causalArgumentPaths(values []string, workspace string) []string {
	seen := make(map[string]bool)
	for _, value := range values {
		candidates := []string{value}
		// Shell reads such as `cat /tmp/notes.md` retain file provenance too.
		if strings.ContainsAny(value, " \t\n") {
			candidates = append(candidates, strings.Fields(value)...)
		}
		for _, candidate := range candidates {
			candidate = strings.Trim(candidate, "\"'();")
			if !filepath.IsAbs(candidate) && workspace == "" {
				continue
			}
			physical, err := canonicalCausalPath(candidate, workspace)
			if err == nil {
				if info, err := os.Stat(physical); err == nil && info.Mode().IsRegular() {
					seen[physical] = true
				}
			}
		}
	}
	paths := make([]string, 0, len(seen))
	for path := range seen {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

func inferCausalInputs(ctx context.Context, state *causalState, request *pb.ToolPreExecuteRequest, consumer int64) ([]string, []CausalTaintEdge, error) {
	values, err := causalJSONStrings(request.ForwardArgsJson)
	if err != nil {
		return nil, nil, err
	}
	fragments := make(map[string]bool)
	if len(state.Fragments) > 0 {
		fragments, err = causalFragmentKeys(ctx, values, state.FragmentKey)
		if err != nil {
			return nil, nil, err
		}
	}
	type edgeKey struct {
		source     int64
		kind, path string
	}
	matched := make(map[edgeKey][]string)
	add := func(source int64, kind, path string, labels []string) {
		if consumer > 0 && source >= consumer {
			return
		}
		key := edgeKey{source, kind, path}
		matched[key] = uniqueTags(append(matched[key], labels...))
	}
	for hash := range fragments {
		for _, origin := range state.Fragments[hash] {
			add(origin.BranchID, "value", "", origin.Taints)
		}
	}
	workspace := request.WorkspaceDir
	for _, path := range causalArgumentPaths(values, workspace) {
		file, exists := state.Files[path]
		if !exists {
			continue
		}
		actual, err := causalFileHash(ctx, path)
		if err != nil {
			return nil, nil, err
		}
		kind := "file"
		if actual != file.SHA256 {
			kind = "file-integrity-change"
		}
		add(file.BranchID, kind, path, file.Taints)
	}
	// A tainted reasoning context can write derived content that no longer
	// contains a literal source fragment. CoW writes inherit that context.
	if taxonomy.SideEffectLevel(request.Level) == taxonomy.L2SandboxCoW {
		for _, node := range state.Graph.Nodes {
			add(node.BranchID, "context", "", node.OutputTaints)
		}
	}
	var labels []string
	var edges []CausalTaintEdge
	for key, tags := range matched {
		if len(tags) == 0 {
			continue
		}
		labels = append(labels, tags...)
		edges = append(edges, CausalTaintEdge{FromBranchID: key.source, ToBranchID: consumer, Kind: key.kind, Path: key.path, Taints: tags})
	}
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.FromBranchID != b.FromBranchID {
			return a.FromBranchID < b.FromBranchID
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Path < b.Path
	})
	return uniqueTags(labels), edges, nil
}

func (e *Engine) inferredCausalTaints(ctx context.Context, request *pb.ToolPreExecuteRequest) ([]string, error) {
	if request.Xid == "" {
		return nil, nil
	}
	state, err := e.loadCausalState(request.Xid)
	if err != nil || state == nil {
		return nil, err
	}
	if state.Graph.Invalidated {
		return nil, errors.New("cannot use invalidated causal graph")
	}
	if request.SessionId != "" && state.Graph.SessionID != request.SessionId {
		return nil, errors.New("causal graph belongs to another session")
	}
	labels, _, err := inferCausalInputs(ctx, state, request, 0)
	if err != nil {
		return nil, err
	}
	// Dynamic privilege restrictions apply to the entire current reasoning
	// context even when a later external action omits the source text.
	for _, node := range state.Graph.Nodes {
		labels = append(labels, node.OutputTaints...)
	}
	return uniqueTags(labels), nil
}

// RecordCausalResult atomically records immutable output evidence, transitive
// value and file provenance, and any newly inferred canonical session labels.
func (e *Engine) RecordCausalResult(ctx context.Context, record *store.BranchControlRecord, resultJSON string, tags []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if record == nil || record.XID == "" || record.BranchID <= 0 || record.Request == nil {
		return errors.New("causal result requires a branch and original request")
	}
	values, err := causalJSONStrings(resultJSON)
	if err != nil {
		return err
	}
	var after map[string]string
	if record.Level == taxonomy.L2SandboxCoW {
		after, err = snapshotCausalWorkspace(ctx, record.Request.WorkspaceDir)
		if err != nil {
			return err
		}
	}
	sum := sha256.Sum256([]byte(resultJSON))
	resultHash := hex.EncodeToString(sum[:])
	argsSum := sha256.Sum256([]byte(record.Request.ForwardArgsJson))
	argsHash := hex.EncodeToString(argsSum[:])
	sourceTags := canonicalSecurityTaints(append(append([]string(nil), tags...), record.Request.TaintTags...))
	return e.store.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var session store.AgentTxSession
		if err := store.GetJSONTx(tx, store.BucketAgentSessions, record.XID, &session); err != nil {
			return err
		}
		if session.SessionID != record.SessionID {
			return errors.New("causal result session mismatch")
		}
		producer, err := producerTx(tx, record.XID)
		if err != nil {
			return err
		}
		if producer.rolledBack() || record.Level != taxonomy.L3DeferredTCC && producer.Decision != "" || record.Level == taxonomy.L3DeferredTCC && producer.Decision != "commit" {
			return errors.New("causal result conflicts with transaction decision")
		}
		current, err := branchTx(tx, record.XID, record.BranchID)
		if err != nil {
			return err
		}
		if current.SessionID != session.SessionID || current.Status != taxonomy.StatusTrying && current.Status != taxonomy.StatusTried && current.Status != taxonomy.StatusCommitting && current.Status != taxonomy.StatusCommitted {
			return errors.New("causal result requires an executing or successful branch")
		}
		state, err := e.causalStateTx(tx, record.XID, session.SessionID)
		if err != nil {
			return err
		}
		if state.Graph.Invalidated {
			return errors.New("causal result targets invalidated graph")
		}
		for _, node := range state.Graph.Nodes {
			if node.BranchID == record.BranchID {
				if node.ResultSHA256 != resultHash || node.ArgsSHA256 != argsHash || !sameTags(node.SourceTaints, sourceTags) {
					return errors.New("causal output conflicts with immutable branch evidence")
				}
				return nil
			}
		}
		if len(state.Graph.Nodes) >= maxCausalNodes {
			return errors.New("causal node budget exceeded")
		}
		inputTags, edges, err := inferCausalInputs(ctx, state, record.Request, record.BranchID)
		if err != nil {
			return err
		}
		outputTags := uniqueTags(append(inputTags, sourceTags...))
		if len(outputTags) > 0 {
			fingerprints, err := causalFragmentKeys(ctx, values, state.FragmentKey)
			if err != nil {
				return err
			}
			for fingerprint := range fingerprints {
				state.Fragments[fingerprint] = append(state.Fragments[fingerprint], causalOrigin{BranchID: record.BranchID, Taints: outputTags})
			}
			if len(state.Fragments) > maxCausalFragments {
				return errors.New("causal fragment budget exceeded")
			}
			originCount := 0
			for _, origins := range state.Fragments {
				originCount += len(origins)
			}
			if originCount > maxCausalFragmentOrigins {
				return errors.New("causal fragment provenance budget exceeded")
			}
		}
		if record.Level == taxonomy.L2SandboxCoW {
			before, ok := state.Baselines[record.BranchID]
			if !ok {
				return errors.New("causal workspace result has no pre-execution baseline")
			}
			for path, hash := range after {
				if previous, exists := before[path]; !exists || previous != hash {
					if len(outputTags) > 0 {
						state.Files[path] = CausalFileTaint{Path: path, SHA256: hash, BranchID: record.BranchID, Taints: outputTags}
					} else {
						delete(state.Files, path)
					}
				}
			}
			for path := range before {
				if _, exists := after[path]; !exists {
					delete(state.Files, path)
				}
			}
			if len(state.Files) > maxCausalFiles {
				return errors.New("causal file budget exceeded")
			}
			delete(state.Baselines, record.BranchID)
		}
		state.Graph.Nodes = append(state.Graph.Nodes, CausalTaintNode{BranchID: record.BranchID, ToolName: record.ToolName, InputTaints: inputTags, OutputTaints: outputTags, ResultSHA256: resultHash, ArgsSHA256: argsHash, SourceTaints: sourceTags})
		sort.Slice(state.Graph.Nodes, func(i, j int) bool { return state.Graph.Nodes[i].BranchID < state.Graph.Nodes[j].BranchID })
		state.Graph.Edges = append(state.Graph.Edges, edges...)
		if len(state.Graph.Edges) > maxCausalEdges {
			return errors.New("causal edge budget exceeded")
		}
		existing := canonicalSecurityTaints(append(append(append([]string(nil), session.Taints...), tags...), record.Request.TaintTags...))
		for _, label := range outputTags {
			found := false
			for _, current := range existing {
				if current == label {
					found = true
					break
				}
			}
			if !found {
				session.Taints = append(session.Taints, label)
				existing = append(existing, label)
			}
		}
		if err := store.PutJSONTx(tx, store.BucketAgentSessions, record.XID, &session); err != nil {
			return err
		}
		return e.saveCausalStateTx(tx, state)
	})
}

// InvalidateCausalGraph retains audit history while disabling active provenance
// and erasing pending pre-execution baselines after a global rollback.
func (e *Engine) InvalidateCausalGraph(xid string) error {
	if xid == "" {
		return errors.New("causal invalidation requires XID")
	}
	existing, err := e.loadCausalState(xid)
	if err != nil {
		return err
	}
	if existing == nil || existing.Graph.Invalidated && len(existing.Baselines) == 0 && len(existing.Fragments) == 0 {
		return nil
	}
	return e.store.Update(func(tx *bolt.Tx) error {
		var encrypted encryptedCausalState
		if err := store.GetJSONTx(tx, BucketCausalGraphs, xid, &encrypted); errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		state, err := e.decodeCausalState(&encrypted)
		if err != nil {
			return err
		}
		if state.Graph.Invalidated && len(state.Baselines) == 0 && len(state.Fragments) == 0 {
			return nil
		}
		state.Graph.Invalidated = true
		state.Baselines = make(map[int64]map[string]string)
		state.Fragments = make(map[string][]causalOrigin)
		return e.saveCausalStateTx(tx, state)
	})
}
