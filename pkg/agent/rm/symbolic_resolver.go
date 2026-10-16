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

package rm

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	bolt "go.etcd.io/bbolt"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

const (
	symbolicPrefix             = "__seata_ref://branch_"
	symbolicMarker             = "__seata_ref"
	maxSymbolicJSONBytes       = 8 << 20
	maxSymbolicJSONNodes       = 100000
	maxSymbolicJSONDepth       = 128
	BucketResolvedDeferredArgs = "agent_resolved_deferred_args"
)

// ErrInvalidSymbolicReference identifies an invalid or unresolved dependency.
// Such arguments must never be passed to a physical tool.
var ErrInvalidSymbolicReference = errors.New("invalid Seata symbolic reference")

// SymbolicReferenceResolver reads committed outputs from the durable branch
// records. There is no process-local output table to lose during a restart.
type SymbolicReferenceResolver struct{ store *store.Store }

func NewSymbolicReferenceResolver(s *store.Store) *SymbolicReferenceResolver {
	return &SymbolicReferenceResolver{store: s}
}

// RejectSymbolicReferences prevents a phase-one physical tool from consuming
// values that will only exist during FIFO deferred confirmation.
func RejectSymbolicReferences(argsJSON string) error {
	if !strings.Contains(argsJSON, symbolicMarker) && !strings.Contains(argsJSON, `\u`) {
		return nil
	}
	value, err := decodeSymbolicJSON(argsJSON)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSymbolicReference, err)
	}
	if containsSymbolicMarker(value) {
		return fmt.Errorf("%w: symbolic arguments require an L3 deferred consumer", ErrInvalidSymbolicReference)
	}
	return nil
}

// ValidateArgs validates the complete dependency graph before a global commit
// decision. An earlier staged output does not exist yet, so only its branch
// identity and path syntax can be checked until physical confirmation.
func (r *SymbolicReferenceResolver) ValidateArgs(xid string, consumerID int64, argsJSON string) error {
	_, err := r.process(xid, consumerID, argsJSON, true, nil)
	return err
}

// ResolveArgs recursively substitutes references using strictly earlier,
// committed L3 branches in the same XID. A whole-token value retains its JSON
// type. Embedded tokens accept scalar values only and become string content.
func (r *SymbolicReferenceResolver) ResolveArgs(xid string, consumerID int64, argsJSON string) (string, error) {
	return r.process(xid, consumerID, argsJSON, false, nil)
}

func (r *SymbolicReferenceResolver) process(xid string, consumerID int64, argsJSON string, validateOnly bool, allowedSources map[int64]bool) (string, error) {
	if r == nil || r.store == nil || xid == "" || consumerID <= 0 {
		return "", fmt.Errorf("%w: durable store, XID and consumer branch are required", ErrInvalidSymbolicReference)
	}
	input, err := decodeSymbolicJSON(argsJSON)
	if err != nil {
		return "", fmt.Errorf("%w: arguments: %v", ErrInvalidSymbolicReference, err)
	}
	if !containsSymbolicMarker(input) {
		return argsJSON, nil
	}
	branches, err := r.store.ListBranches(xid)
	if err != nil {
		return "", err
	}
	sources := make(map[int64]*store.BranchControlRecord, len(branches))
	for _, b := range branches {
		sources[b.BranchID] = b
	}
	outputs := make(map[int64]any)
	expandedBytes := len(argsJSON)
	lookup := func(ref symbolicReference) (any, error) {
		if ref.branchID >= consumerID {
			return nil, errors.New("self, forward and cyclic branch references are forbidden")
		}
		if allowedSources != nil && !allowedSources[ref.branchID] {
			return nil, errors.New("symbolic producer is not registered in this global commit")
		}
		source := sources[ref.branchID]
		if source == nil {
			return nil, errors.New("referenced branch does not belong to this transaction")
		}
		if source.Level != taxonomy.L3DeferredTCC {
			return nil, errors.New("reference source must be an L3 deferred branch")
		}
		switch source.Status {
		case taxonomy.StatusStaged, taxonomy.StatusAwaitingApproval, taxonomy.StatusCommitting:
			if validateOnly {
				if source.Request != nil && source.Request.CustomMockReceiptJson != "" {
					declared, err := decodeSymbolicJSON(source.MockReceiptJSON)
					if err != nil {
						return nil, fmt.Errorf("declared staged receipt: %w", err)
					}
					if _, err = ref.selectValue(declared); err != nil {
						return nil, fmt.Errorf("reference is absent from declared staged receipt: %w", err)
					}
				}
				return nil, nil
			}
			return nil, errors.New("referenced branch is not durably committed")
		case taxonomy.StatusCommitted:
		default:
			return nil, errors.New("referenced branch has no committed output")
		}
		output, ok := outputs[ref.branchID]
		if !ok {
			result := source.ForwardResultJSON
			if result == "" {
				result = "null"
			}
			output, err = decodeSymbolicJSON(result)
			if err != nil {
				return nil, fmt.Errorf("committed branch output: %w", err)
			}
			outputs[ref.branchID] = output
		}
		value, err := ref.selectValue(output)
		if err != nil {
			return nil, err
		}
		if containsSymbolicMarker(value) {
			return nil, errors.New("referenced output itself contains an unresolved symbol")
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		expandedBytes += len(encoded)
		if expandedBytes > maxSymbolicJSONBytes {
			return nil, errors.New("symbolic expansion exceeds size limit")
		}
		return value, nil
	}
	output, err := walkSymbolicJSON(input, lookup, validateOnly)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidSymbolicReference, err)
	}
	if validateOnly {
		return argsJSON, nil
	}
	encoded, err := json.Marshal(output)
	if err != nil {
		return "", err
	}
	if len(encoded) > maxSymbolicJSONBytes {
		return "", fmt.Errorf("%w: resolved arguments exceed size limit", ErrInvalidSymbolicReference)
	}
	return string(encoded), nil
}

type symbolicPathComponent struct {
	field string
	index int
	array bool
}
type symbolicReference struct {
	branchID int64
	path     []symbolicPathComponent
	end      int
}

func identifierStart(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func identifierPart(c byte) bool  { return identifierStart(c) || c >= '0' && c <= '9' }

// parseSymbolicReference starts at the reserved marker. Its path grammar is
// deliberately unambiguous: $.field.nested[0].id, including a root $ value.
func parseSymbolicReference(text string) (symbolicReference, error) {
	var ref symbolicReference
	if !strings.HasPrefix(text, symbolicPrefix) {
		return ref, errors.New("malformed symbolic scheme or branch prefix")
	}
	i := len(symbolicPrefix)
	start := i
	for i < len(text) && text[i] >= '0' && text[i] <= '9' {
		i++
	}
	id, err := strconv.ParseInt(text[start:i], 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != text[start:i] {
		return ref, errors.New("invalid symbolic branch ID")
	}
	ref.branchID = id
	if i+2 > len(text) || text[i:i+2] != "/$" {
		return ref, errors.New("symbolic reference requires a JSON path beginning with /$")
	}
	i += 2
	for i < len(text) {
		switch text[i] {
		case '.':
			i++
			start = i
			if i >= len(text) || !identifierStart(text[i]) {
				return ref, errors.New("invalid symbolic object field")
			}
			for i < len(text) && identifierPart(text[i]) {
				i++
			}
			ref.path = append(ref.path, symbolicPathComponent{field: text[start:i]})
		case '[':
			i++
			start = i
			for i < len(text) && text[i] >= '0' && text[i] <= '9' {
				i++
			}
			index, err := strconv.ParseUint(text[start:i], 10, 31)
			if err != nil || i >= len(text) || text[i] != ']' || strconv.FormatUint(index, 10) != text[start:i] {
				return ref, errors.New("invalid symbolic array index")
			}
			i++
			ref.path = append(ref.path, symbolicPathComponent{array: true, index: int(index)})
		default:
			ref.end = i
			return ref, nil
		}
		if len(ref.path) > maxSymbolicJSONDepth {
			return ref, errors.New("symbolic path exceeds depth limit")
		}
	}
	ref.end = i
	return ref, nil
}

func (ref symbolicReference) selectValue(value any) (any, error) {
	for _, part := range ref.path {
		if part.array {
			values, ok := value.([]any)
			if !ok || part.index >= len(values) {
				return nil, errors.New("symbolic array path does not exist")
			}
			value = values[part.index]
		} else {
			values, ok := value.(map[string]any)
			if !ok {
				return nil, errors.New("symbolic field path is not an object")
			}
			value, ok = values[part.field]
			if !ok {
				return nil, errors.New("symbolic field path does not exist")
			}
		}
	}
	return value, nil
}

func walkSymbolicJSON(value any, lookup func(symbolicReference) (any, error), validateOnly bool) (any, error) {
	switch current := value.(type) {
	case map[string]any:
		for key, child := range current {
			if strings.Contains(key, symbolicMarker) {
				return nil, errors.New("symbolic object keys are forbidden")
			}
			next, err := walkSymbolicJSON(child, lookup, validateOnly)
			if err != nil {
				return nil, err
			}
			current[key] = next
		}
	case []any:
		for i, child := range current {
			next, err := walkSymbolicJSON(child, lookup, validateOnly)
			if err != nil {
				return nil, err
			}
			current[i] = next
		}
	case string:
		position := strings.Index(current, symbolicMarker)
		if position < 0 {
			return value, nil
		}
		var result strings.Builder
		remaining := current
		for position >= 0 {
			result.WriteString(remaining[:position])
			ref, err := parseSymbolicReference(remaining[position:])
			if err != nil {
				return nil, err
			}
			selected, err := lookup(ref)
			if err != nil {
				return nil, err
			}
			if !validateOnly {
				if position == 0 && ref.end == len(remaining) && remaining == current {
					return selected, nil
				}
				switch scalar := selected.(type) {
				case string:
					result.WriteString(scalar)
				case json.Number:
					result.WriteString(string(scalar))
				case bool:
					result.WriteString(strconv.FormatBool(scalar))
				case nil:
					result.WriteString("null")
				default:
					return nil, errors.New("embedded symbolic reference must select a scalar JSON value")
				}
				if result.Len() > maxSymbolicJSONBytes {
					return nil, errors.New("resolved string exceeds size limit")
				}
			}
			remaining = remaining[position+ref.end:]
			position = strings.Index(remaining, symbolicMarker)
		}
		result.WriteString(remaining)
		if !validateOnly {
			return result.String(), nil
		}
	}
	return value, nil
}

func containsSymbolicMarker(value any) bool {
	switch current := value.(type) {
	case string:
		return strings.Contains(current, symbolicMarker)
	case map[string]any:
		for key, child := range current {
			if strings.Contains(key, symbolicMarker) || containsSymbolicMarker(child) {
				return true
			}
		}
	case []any:
		for _, child := range current {
			if containsSymbolicMarker(child) {
				return true
			}
		}
	}
	return false
}

func decodeSymbolicJSON(text string) (any, error) {
	if len(text) > maxSymbolicJSONBytes {
		return nil, errors.New("JSON exceeds size limit")
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	nodes := 0
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		nodes++
		if depth > maxSymbolicJSONDepth || nodes > maxSymbolicJSONNodes {
			return nil, errors.New("JSON exceeds structural limit")
		}
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		delimiter, composite := token.(json.Delim)
		if !composite {
			return token, nil
		}
		switch delimiter {
		case '{':
			result := make(map[string]any)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errors.New("object key is not a string")
				}
				if _, exists := result[key]; exists {
					return nil, errors.New("duplicate JSON object key")
				}
				child, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				result[key] = child
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return nil, errors.New("unterminated JSON object")
			}
			return result, nil
		case '[':
			result := make([]any, 0)
			for decoder.More() {
				child, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				result = append(result, child)
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return nil, errors.New("unterminated JSON array")
			}
			return result, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	}
	value, err := read(0)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON content")
	}
	return value, nil
}

type resolvedDeferredArgs struct {
	SourceSHA256 string `json:"source_sha256"`
	Ciphertext   []byte `json:"ciphertext"`
	Nonce        []byte `json:"nonce"`
}

// freezeResolvedArgs persists exact encrypted callback arguments before dispatch.
// Subsequent attempts reuse these bytes without re-reading mutable dependencies.
func (r *SymbolicReferenceResolver) freezeResolvedArgs(xid string, branchID int64, argsJSON string) (string, error) {
	fingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte(argsJSON)))
	key := store.BranchIDKey(xid, branchID)
	decode := func(record *resolvedDeferredArgs) (string, error) {
		if record.SourceSHA256 != fingerprint {
			return "", errors.New("staged arguments changed after symbolic resolution")
		}
		plain, err := r.store.DecryptPayload(record.Ciphertext, record.Nonce)
		return string(plain), err
	}
	var previous resolvedDeferredArgs
	if err := r.store.GetJSON(BucketResolvedDeferredArgs, key, &previous); err == nil {
		return decode(&previous)
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	resolved, err := r.ResolveArgs(xid, branchID, argsJSON)
	if err != nil {
		return "", err
	}
	ciphertext, nonce, err := r.store.EncryptPayload([]byte(resolved))
	if err != nil {
		return "", err
	}
	saved := resolvedDeferredArgs{SourceSHA256: fingerprint, Ciphertext: ciphertext, Nonce: nonce}
	err = r.store.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists([]byte(BucketResolvedDeferredArgs))
		if err != nil {
			return err
		}
		if raw := bucket.Get([]byte(key)); raw != nil {
			if err := json.Unmarshal(bytes.Clone(raw), &saved); err != nil {
				return err
			}
			return nil
		}
		return store.PutJSONTx(tx, BucketResolvedDeferredArgs, key, &saved)
	})
	if err != nil {
		return "", err
	}
	return decode(&saved)
}
