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

package store

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"path/filepath"
	"sync"
	"testing"
)

func TestAuthenticationMACUsesPrivateKeyCopyAndIndependentResults(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	original := append([]byte(nil), key...)
	cipher, err := NewPayloadCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	key[0] ^= 0xff
	message := []byte("seata-agent/approval/v1:state")
	reference := hmac.New(sha256.New, original)
	_, _ = reference.Write(message)
	expected := reference.Sum(nil)
	actual := cipher.AuthenticationMAC(message)
	if !hmac.Equal(actual, expected) {
		t.Fatal("MAC changed after caller mutated original key slice")
	}
	actual[0] ^= 0xff
	if !hmac.Equal(cipher.AuthenticationMAC(message), expected) {
		t.Fatal("MAC results alias internal authentication state")
	}
	if hmac.Equal(cipher.AuthenticationMAC([]byte("other-domain:state")), expected) {
		t.Fatal("different protocol message received the same MAC")
	}
	var group sync.WaitGroup
	for i := 0; i < 32; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if !hmac.Equal(cipher.AuthenticationMAC(message), expected) {
				t.Error("concurrent MAC computation changed result")
			}
		}()
	}
	group.Wait()
}

func TestStoreAuthenticationMACSurvivesReopenAndRejectsOtherKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	key := bytes.Repeat([]byte{0x11}, 32)
	s, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("authenticated continuity state")
	first := s.AuthenticationMAC(message)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(first, s.AuthenticationMAC(message)) {
		t.Fatal("same durable key did not reproduce MAC after restart")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, bytes.Repeat([]byte{0x12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if hmac.Equal(first, s.AuthenticationMAC(message)) {
		t.Fatal("different master key authenticated the same MAC")
	}
}
