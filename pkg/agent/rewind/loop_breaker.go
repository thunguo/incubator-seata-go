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

package rewind

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"strings"

	bolt "go.etcd.io/bbolt"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

const failedFingerprintsBucket = "failed_fingerprints"

// LoopBreakerResult is a durable decision about a previously rolled-back
// action. A repeated RPC receives exactly its original decision and hit count.
type LoopBreakerResult struct {
	Blocked     bool   `json:"blocked"`
	Aborted     bool   `json:"aborted"`
	Reason      string `json:"reason,omitempty"`
	OriginalXID string `json:"original_xid,omitempty"`
	HitCount    int    `json:"hit_count"`
}

// TrajectoryLoopBreaker remembers failed action hashes within one worker
// session. Failure candidates become active only after the TC has durably
// finished rollback, including rollbacks completed by background recovery.
type TrajectoryLoopBreaker struct{ store *store.Store }

type failedAction struct {
	SessionID   string          `json:"session_id"`
	ToolName    string          `json:"tool_name"`
	Fingerprint string          `json:"fingerprint"`
	Failures    []failedAttempt `json:"failures"`
	HitCount    int             `json:"hit_count"`
}

type failedAttempt struct {
	XID    string `json:"xid"`
	Reason string `json:"reason"`
}

type blockedRequest struct {
	Fingerprint string            `json:"fingerprint"`
	Result      LoopBreakerResult `json:"result"`
}

func NewTrajectoryLoopBreaker(s *store.Store) *TrajectoryLoopBreaker {
	return &TrajectoryLoopBreaker{store: s}
}

// Fingerprint never returns or persists the normalized arguments themselves.
func (b *TrajectoryLoopBreaker) Fingerprint(sessionID, toolName, argsJSON string) (string, error) {
	return Fingerprint(sessionID, toolName, argsJSON)
}

// Fingerprint uses exact structural JSON normalization and conservative
// path/shell normalization. It deliberately retains every command flag and
// quoted byte instead of attempting fuzzy similarity between different effects.
func Fingerprint(sessionID, toolName, argsJSON string) (string, error) {
	if sessionID == "" || toolName == "" {
		return "", errors.New("loop-breaker requires session ID and tool name")
	}
	if argsJSON == "" {
		argsJSON = "{}"
	}
	if len(argsJSON) > 8<<20 {
		return "", errors.New("loop-breaker arguments exceed 8 MiB")
	}
	decoder := json.NewDecoder(strings.NewReader(argsJSON))
	decoder.UseNumber()
	count := 0
	value, err := readActionJSON(decoder, 0, &count)
	if err != nil {
		return "", fmt.Errorf("normalize loop-breaker arguments: %w", err)
	}
	if _, err = decoder.Token(); !errors.Is(err, io.EOF) {
		return "", errors.New("loop-breaker arguments contain trailing JSON")
	}
	value, err = normalizeActionValue(value, "", false)
	if err != nil {
		return "", err
	}
	// JSON encoding sorts all map keys. Length-delimited structural components
	// avoid collisions from colons embedded in session IDs or tool names.
	encoded, err := json.Marshal([]any{sessionID, toolName, value})
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(encoded)
	return hex.EncodeToString(hash[:]), nil
}

// RecordFailure saves a hash-only candidate before rollback starts. Callers
// supply a user-safe diagnostic reason, never raw tool arguments or credentials.
func (b *TrajectoryLoopBreaker) RecordFailure(sessionID, failedXID, toolName, argsJSON, reason string) error {
	fingerprint, err := b.Fingerprint(sessionID, toolName, argsJSON)
	if err != nil {
		return err
	}
	return b.RecordFingerprint(sessionID, failedXID, toolName, fingerprint, reason)
}

// RecordFingerprint accepts a precomputed action hash when plaintext arguments
// have already been scrubbed. Re-recording the same failure is idempotent.
func (b *TrajectoryLoopBreaker) RecordFingerprint(sessionID, failedXID, toolName, fingerprint, reason string) error {
	if b == nil || b.store == nil || sessionID == "" || failedXID == "" || toolName == "" {
		return errors.New("loop-breaker requires store, session, failed XID and tool name")
	}
	decoded, err := hex.DecodeString(fingerprint)
	if err != nil || len(decoded) != sha256.Size {
		return errors.New("loop-breaker fingerprint must be a SHA256 hash")
	}
	fingerprint = strings.ToLower(fingerprint)
	return b.store.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists([]byte(failedFingerprintsBucket)); err != nil {
			return err
		}
		key := "action:" + fingerprint
		var action failedAction
		err := store.GetJSONTx(tx, failedFingerprintsBucket, key, &action)
		if errors.Is(err, store.ErrNotFound) {
			action = failedAction{SessionID: sessionID, ToolName: toolName, Fingerprint: fingerprint}
		} else if err != nil {
			return err
		}
		if action.SessionID != sessionID || action.ToolName != toolName {
			return errors.New("loop-breaker fingerprint belongs to a different session or tool")
		}
		for _, previous := range action.Failures {
			if previous.XID == failedXID {
				return nil
			}
		}
		// Reasons are diagnostics, not an unbounded copy of a provider payload.
		if len(reason) > 2048 {
			reason = reason[:2048]
		}
		action.Failures = append(action.Failures, failedAttempt{XID: failedXID, Reason: reason})
		return store.PutJSONTx(tx, failedFingerprintsBucket, key, &action)
	})
}

// Check is read-only when no completed failed action matches. A blocked action
// atomically records its request identity and counter before returning denial.
// Calls for branches already reserved must first use the coordinator's durable
// PRE cache, so an earlier successful PRE is never reclassified by later history.
func (b *TrajectoryLoopBreaker) Check(sessionID, currentXID, idempotencyKey, toolName, argsJSON string) (LoopBreakerResult, error) {
	if b == nil || b.store == nil || currentXID == "" || idempotencyKey == "" {
		return LoopBreakerResult{}, errors.New("loop-breaker requires store, current XID and idempotency key")
	}
	fingerprint, err := b.Fingerprint(sessionID, toolName, argsJSON)
	if err != nil {
		return LoopBreakerResult{}, err
	}
	identity, _ := json.Marshal([]string{sessionID, currentXID, idempotencyKey})
	identityHash := sha256.Sum256(identity)
	requestKey := "request:" + hex.EncodeToString(identityHash[:])
	var result LoopBreakerResult
	var matching bool
	err = b.store.View(func(tx *bolt.Tx) error {
		var err error
		result, matching, err = inspectFailedAction(tx, requestKey, fingerprint, currentXID)
		return err
	})
	if err != nil || !matching || result.Blocked {
		return result, err
	}
	err = b.store.Update(func(tx *bolt.Tx) error {
		var err error
		result, matching, err = inspectFailedAction(tx, requestKey, fingerprint, currentXID)
		if err != nil || !matching || result.Blocked {
			return err
		}
		var action failedAction
		if err = store.GetJSONTx(tx, failedFingerprintsBucket, "action:"+fingerprint, &action); err != nil {
			return err
		}
		if action.HitCount < 1<<30 {
			action.HitCount++
		}
		result.Blocked, result.Aborted, result.HitCount = true, action.HitCount >= 2, action.HitCount
		var original failedAttempt
		for _, failure := range action.Failures {
			if failure.XID == result.OriginalXID {
				original = failure
				break
			}
		}
		result.Reason = fmt.Sprintf("[SEATA_LOOP_BREAKER] LOOP_BREAKER_ALERT: You already attempted this tool call (%s) in a previous rolled-back transaction (XID=%s) and it failed due to [%s]. Repeating identical failed actions is strictly blocked. You MUST choose a different tool or modify your parameters.", action.ToolName, original.XID, original.Reason)
		if result.Aborted {
			result.Reason = "ABORTED_BY_LOOP_BREAKER: " + result.Reason
		}
		if err = store.PutJSONTx(tx, failedFingerprintsBucket, "action:"+fingerprint, &action); err != nil {
			return err
		}
		return store.PutJSONTx(tx, failedFingerprintsBucket, requestKey, blockedRequest{Fingerprint: fingerprint, Result: result})
	})
	return result, err
}

func inspectFailedAction(tx *bolt.Tx, requestKey, fingerprint, currentXID string) (LoopBreakerResult, bool, error) {
	var prior blockedRequest
	err := store.GetJSONTx(tx, failedFingerprintsBucket, requestKey, &prior)
	if err == nil {
		if prior.Fingerprint != fingerprint {
			return LoopBreakerResult{}, false, store.ErrIdempotencyConflict
		}
		return prior.Result, true, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return LoopBreakerResult{}, false, err
	}
	var action failedAction
	err = store.GetJSONTx(tx, failedFingerprintsBucket, "action:"+fingerprint, &action)
	if errors.Is(err, store.ErrNotFound) {
		return LoopBreakerResult{}, false, nil
	} else if err != nil {
		return LoopBreakerResult{}, false, err
	}
	for _, failure := range action.Failures {
		if failure.XID == currentXID {
			continue
		}
		var global struct {
			Status string `json:"status"`
		}
		err = store.GetJSONTx(tx, store.BucketGlobalSessions, failure.XID, &global)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return LoopBreakerResult{}, false, err
		}
		if global.Status == "Rollbacked" {
			return LoopBreakerResult{OriginalXID: failure.XID}, true, nil
		}
	}
	return LoopBreakerResult{}, false, nil
}

func readActionJSON(decoder *json.Decoder, depth int, count *int) (any, error) {
	(*count)++
	if depth > 128 || *count > 1<<20 {
		return nil, errors.New("JSON normalization complexity limit exceeded")
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			result := make(map[string]any)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errors.New("JSON object requires string keys")
				}
				if _, exists := result[key]; exists {
					return nil, errors.New("duplicate JSON object key")
				}
				child, err := readActionJSON(decoder, depth+1, count)
				if err != nil {
					return nil, err
				}
				result[key] = child
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errors.New("unterminated JSON object")
			}
			return result, nil
		case '[':
			result := []any{}
			for decoder.More() {
				child, err := readActionJSON(decoder, depth+1, count)
				if err != nil {
					return nil, err
				}
				result = append(result, child)
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errors.New("unterminated JSON array")
			}
			return result, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	case json.Number:
		return canonicalActionNumber(string(value))
	default:
		return value, nil
	}
}

func canonicalActionNumber(number string) (json.Number, error) {
	if len(number) > 4096 {
		return "", errors.New("JSON number exceeds normalization limit")
	}
	negative := strings.HasPrefix(number, "-")
	number = strings.TrimPrefix(number, "-")
	parts := strings.FieldsFunc(number, func(r rune) bool { return r == 'e' || r == 'E' })
	var exponent big.Int
	if len(parts) == 2 {
		if len(parts[1]) > 128 {
			return "", errors.New("JSON exponent exceeds normalization limit")
		}
		exponent.SetString(strings.TrimPrefix(parts[1], "+"), 10)
	}
	mantissa := parts[0]
	if dot := strings.IndexByte(mantissa, '.'); dot >= 0 {
		exponent.Sub(&exponent, big.NewInt(int64(len(mantissa)-dot-1)))
		mantissa = mantissa[:dot] + mantissa[dot+1:]
	}
	mantissa = strings.TrimLeft(mantissa, "0")
	if mantissa == "" {
		return "0", nil
	}
	trimmed := strings.TrimRight(mantissa, "0")
	exponent.Add(&exponent, big.NewInt(int64(len(mantissa)-len(trimmed))))
	if negative {
		trimmed = "-" + trimmed
	}
	if exponent.Sign() == 0 {
		return json.Number(trimmed), nil
	}
	return json.Number(trimmed + "e" + exponent.String()), nil
}

func normalizeActionValue(value any, field string, inArray bool) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			normalized, err := normalizeActionValue(child, strings.ToLower(key), false)
			if err != nil {
				return nil, err
			}
			typed[key] = normalized
		}
	case []any:
		for index, child := range typed {
			normalized, err := normalizeActionValue(child, field, true)
			if err != nil {
				return nil, err
			}
			typed[index] = normalized
		}
	case string:
		if actionPathField(field) && typed != "" && !strings.Contains(typed, "://") {
			return filepath.Abs(filepath.Clean(typed))
		}
		if !inArray && (field == "command" || field == "cmd" || field == "shell_command") {
			return normalizeShellSpacing(typed), nil
		}
	}
	return value, nil
}

func actionPathField(field string) bool {
	switch field {
	case "path", "paths", "file_path", "file_paths", "directory", "directories", "dir", "cwd", "working_directory", "workspace", "workspace_root", "workspace_path", "source_path", "destination_path", "src_path", "dst_path", "root_path":
		return true
	default:
		return false
	}
}

func normalizeShellSpacing(command string) string {
	// Substitution and heredoc grammars can make apparently insignificant
	// whitespace meaningful. Keep such commands byte-for-byte unchanged.
	if strings.Contains(command, "$(") || strings.Contains(command, "${") || strings.Contains(command, "<<") || strings.ContainsRune(command, '`') {
		return command
	}
	var result strings.Builder
	var quote byte
	space := false
	for index := 0; index < len(command); index++ {
		character := command[index]
		if quote == 0 && (character == ' ' || character == '\t') {
			space = true
			continue
		}
		if space && result.Len() > 0 {
			result.WriteByte(' ')
		}
		space = false
		result.WriteByte(character)
		if character == '\\' && quote != '\'' {
			if index+1 < len(command) {
				index++
				result.WriteByte(command[index])
			}
			continue
		}
		if quote == 0 && (character == '\'' || character == '"') {
			quote = character
		} else if character == quote {
			quote = 0
		}
	}
	if quote != 0 {
		return command
	}
	return result.String()
}
