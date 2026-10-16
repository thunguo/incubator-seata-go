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

package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type PayloadCipher struct {
	aead cipher.AEAD
	// Retain a private copy for authentication without exposing the master key.
	authenticationKey [32]byte
}

// NewPayloadCipher uses a caller-provided AES-256 key or the durable local
// master key. The key is never persisted in the agent database.
func NewPayloadCipher(key []byte) (*PayloadCipher, error) {
	if len(key) == 0 {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("locate master key directory: %w", err)
		}
		key, err = LoadOrCreateMasterKey(filepath.Join(home, ".seata-agent", "master.key"))
		if err != nil {
			return nil, err
		}
	}
	if len(key) != 32 {
		return nil, errors.New("AES-256 master key must be exactly 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	crypt := &PayloadCipher{aead: aead}
	copy(crypt.authenticationKey[:], key)
	return crypt, nil
}

// LoadOrCreateMasterKey atomically publishes a complete, fsynced key using a
// hard link. Concurrent daemon starts never observe a partially written key.
func LoadOrCreateMasterKey(path string) ([]byte, error) {
	read := func() ([]byte, error) {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("master key must be a regular file")
		}
		if info.Mode().Perm() != 0600 {
			return nil, errors.New("master key permissions must be 0600")
		}
		key, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(key) != 32 {
			return nil, errors.New("master key file must contain exactly 32 bytes")
		}
		return key, nil
	}
	if key, err := read(); err == nil {
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, ".master-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(key)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err = os.Link(f.Name(), path); err != nil {
		if os.IsExist(err) {
			return read()
		}
		return nil, fmt.Errorf("publish master key: %w", err)
	}
	directory, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	syncErr := directory.Sync()
	closeErr = directory.Close()
	if syncErr != nil {
		return nil, syncErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return key, nil
}

func (c *PayloadCipher) EncryptPayload(plaintext []byte) ([]byte, []byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	return c.aead.Seal(nil, nonce, plaintext, nil), nonce, nil
}

func (c *PayloadCipher) DecryptPayload(ciphertext, nonce []byte) ([]byte, error) {
	if len(nonce) != c.aead.NonceSize() {
		return nil, errors.New("invalid AES-GCM nonce length")
	}
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("authenticate staged payload: %w", err)
	}
	return plaintext, nil
}

func (s *Store) EncryptPayload(plaintext []byte) ([]byte, []byte, error) {
	return s.cipher.EncryptPayload(plaintext)
}

func (s *Store) DecryptPayload(ciphertext, nonce []byte) ([]byte, error) {
	return s.cipher.DecryptPayload(ciphertext, nonce)
}

// AuthenticationMAC authenticates protocol-domain-separated messages using the
// local master key. The key remains private; each call returns independent bytes.
func (s *Store) AuthenticationMAC(message []byte) []byte {
	return s.cipher.AuthenticationMAC(message)
}

func (c *PayloadCipher) AuthenticationMAC(message []byte) []byte {
	mac := hmac.New(sha256.New, c.authenticationKey[:])
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}
