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

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

const maxRuntimeMetadataBytes = 64 << 10

func discoverControlAddress() (string, error) {
	var candidates []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if physical, err := filepath.EvalSymlinks(home); err == nil {
			candidates = append(candidates, filepath.Join(physical, ".seata-agent", "run", "daemon.json"))
		}
	}
	if temporary, err := filepath.EvalSymlinks("/tmp"); err == nil {
		candidates = append(candidates, filepath.Join(temporary, "seata-agent-"+strconv.Itoa(os.Geteuid()), "run", "daemon.json"))
	}
	return discoverControlAddressFrom(candidates)
}

func discoverControlAddressFrom(candidates []string) (string, error) {
	var firstError error
	for _, path := range candidates {
		address, err := readRuntimeControlAddress(path)
		if err == nil {
			return address, nil
		}
		if !errors.Is(err, os.ErrNotExist) && firstError == nil {
			firstError = fmt.Errorf("read private daemon runtime metadata (or use --addr): %w", err)
		}
	}
	if firstError != nil {
		return "", firstError
	}
	return defaultAddress, nil
}

func readRuntimeControlAddress(path string) (string, error) {
	// Only daemon-owned directories are inspected. OS aliases above the home
	// or /tmp directory were already resolved before constructing these paths.
	for _, directory := range []string{filepath.Dir(filepath.Dir(path)), filepath.Dir(path)} {
		info, err := os.Lstat(directory)
		if err != nil {
			return "", err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
			return "", errors.New("daemon runtime directories must be private physical directories owned by this user")
		}
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode().Perm()&0077 != 0 || info.Size() > maxRuntimeMetadataBytes {
		return "", errors.New("daemon runtime metadata must be a private owned regular file of at most 64 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRuntimeMetadataBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxRuntimeMetadataBytes {
		return "", errors.New("daemon runtime metadata exceeds 64 KiB")
	}
	var metadata struct {
		PID                int    `json:"pid"`
		HTTPConsoleAddress string `json:"http_console_addr"`
	}
	if err := json.Unmarshal(data, &metadata); err != nil || metadata.PID <= 0 {
		return "", errors.New("daemon runtime metadata is invalid")
	}
	host, port, err := net.SplitHostPort(metadata.HTTPConsoleAddress)
	if err != nil {
		return "", errors.New("daemon runtime metadata has no valid HTTP console address")
	}
	ip := net.ParseIP(host)
	number, err := strconv.ParseUint(port, 10, 16)
	if ip == nil || !ip.IsLoopback() || err != nil || number == 0 {
		return "", errors.New("daemon runtime HTTP console must use a loopback IP and a bound nonzero port")
	}
	return "http://" + net.JoinHostPort(ip.String(), strconv.FormatUint(number, 10)), nil
}
