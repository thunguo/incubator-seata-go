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

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

// ZeroConfigPaths identifies the private state owned by an automatically
// bootstrapped daemon. It is separate from Default so loading configuration
// remains free of filesystem changes.
type ZeroConfigPaths struct {
	BaseDir      string
	DataDir      string
	ShadowDir    string
	LogsDir      string
	RunDir       string
	PIDPath      string
	MetadataPath string
	LogPath      string
}

// PrepareZeroConfig initializes a private local standalone deployment without
// reading YAML or a configuration center. Existing state is reused, including
// the encryption key. Unavailable home directories fall back to a per-user
// directory under /tmp; unsafe existing state fails closed.
func PrepareZeroConfig() (Config, *ZeroConfigPaths, error) {
	home, _ := os.UserHomeDir()
	return prepareZeroConfig(home, filepath.Join("/tmp", "seata-agent-"+strconv.Itoa(os.Geteuid())))
}

func prepareZeroConfig(home, fallbackBase string) (Config, *ZeroConfigPaths, error) {
	if home != "" {
		physicalHome, err := filepath.EvalSymlinks(home)
		if err == nil {
			info, statErr := os.Stat(physicalHome)
			if statErr == nil && info.IsDir() {
				if ownedByCurrentUser(info) && info.Mode().Perm()&0300 == 0300 {
					c, paths, initErr := prepareZeroConfigAt(filepath.Join(physicalHome, ".seata-agent"))
					if initErr == nil {
						return c, paths, nil
					}
					if !errors.Is(initErr, os.ErrPermission) {
						return Config{}, nil, initErr
					}
				}
			}
		}
	}
	c, paths, err := prepareZeroConfigAt(fallbackBase)
	if err != nil {
		return Config{}, nil, fmt.Errorf("initialize fallback agent state: %w", err)
	}
	return c, paths, nil
}

func prepareZeroConfigAt(base string) (Config, *ZeroConfigPaths, error) {
	if !filepath.IsAbs(base) {
		return Config{}, nil, errors.New("zero-config state requires an absolute directory")
	}
	// The parent can be an operating-system alias such as macOS /tmp. Resolve
	// it once, then reject links in every daemon-owned path below it.
	parent, err := filepath.EvalSymlinks(filepath.Dir(base))
	if err != nil {
		return Config{}, nil, err
	}
	base = filepath.Join(parent, filepath.Base(base))
	p := &ZeroConfigPaths{BaseDir: base, DataDir: filepath.Join(base, "data"), ShadowDir: filepath.Join(base, "shadow"), LogsDir: filepath.Join(base, "logs"), RunDir: filepath.Join(base, "run")}
	p.PIDPath = filepath.Join(p.RunDir, "daemon.pid")
	p.MetadataPath = filepath.Join(p.RunDir, "daemon.json")
	p.LogPath = filepath.Join(p.LogsDir, "daemon.log")
	for _, path := range []string{p.BaseDir, p.DataDir, p.ShadowDir, p.LogsDir, p.RunDir} {
		if err := privateZeroConfigDirectory(path); err != nil {
			return Config{}, nil, fmt.Errorf("initialize agent directory %q: %w", path, err)
		}
	}
	c := Default()
	c.Runtime = p
	c.StorePath = filepath.Join(p.DataDir, "seata_agent.db")
	c.MasterKeyPath = filepath.Join(p.BaseDir, "master.key")
	c.ShadowDir = p.ShadowDir
	c.SocketPath = filepath.Join("/tmp", "seata-agent-"+strconv.Itoa(os.Geteuid())+".sock")
	c.GRPCAddress = ""
	c.TC.Mode = "standalone"
	c.TC.Address = "127.0.0.1:0"
	c.TC.AllowPortFallback = true
	c.HTTPAddress = "127.0.0.1:0"
	database := filepath.Join(p.DataDir, "business.sqlite")
	c.SQLDataSources = map[string]SQLDataSource{"default": {Driver: "sqlite3", DSN: database + "?_busy_timeout=5000"}}
	// Reserve data files privately before bbolt or SQLite can create them with
	// process-umask-dependent permissions. No business tables are initialized.
	for _, path := range []string{c.StorePath, database, p.LogPath} {
		if err := privateZeroConfigFile(path); err != nil {
			return Config{}, nil, fmt.Errorf("initialize agent file %q: %w", path, err)
		}
	}
	if err := prepareZeroConfigMasterKey(c.MasterKeyPath); err != nil {
		return Config{}, nil, fmt.Errorf("initialize agent master key: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, nil, err
	}
	return c, p, nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func privateZeroConfigDirectory(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || !ownedByCurrentUser(info) {
		return errors.New("private state must be an owned physical directory")
	}
	if info.Mode().Perm() != 0700 {
		return os.Chmod(path, 0700)
	}
	return nil
}

func privateZeroConfigFile(path string) error {
	descriptor, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(descriptor), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !privateOwnedRegularFile(info) {
		return errors.New("private state must be an owned regular file")
	}
	return file.Chmod(0600)
}

func privateOwnedRegularFile(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && stat.Uid == uint32(os.Geteuid()) && stat.Nlink == 1
}

// A separate stable inode serializes the key's atomic hard-link publication.
// This lets us reject permanently hardlinked key files without mistaking the
// legitimate publication's brief two-link interval for a hostile key. The
// local mutex also covers platforms whose flock ownership is process-scoped.
var zeroConfigKeyMutex sync.Mutex

func prepareZeroConfigMasterKey(path string) error {
	zeroConfigKeyMutex.Lock()
	defer zeroConfigKeyMutex.Unlock()
	lockPath := filepath.Join(filepath.Dir(path), ".master-key.init.lock")
	descriptor, err := syscall.Open(lockPath, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("open master key initialization lock: %w", err)
	}
	lock := os.NewFile(uintptr(descriptor), lockPath)
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil {
		return err
	}
	if !privateOwnedRegularFile(info) {
		return errors.New("master key initialization lock must be an owned regular file with a single link")
	}
	if err := lock.Chmod(0600); err != nil {
		return err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	if info, err := os.Lstat(path); err == nil {
		if !privateOwnedRegularFile(info) {
			return errors.New("master key must be an owned regular file with a single link")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	_, err = store.LoadOrCreateMasterKey(path)
	return err
}
