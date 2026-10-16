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

package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// ErrDaemonAlreadyRunning means another process holds the daemon's PID lock.
// A stale PID alone never prevents startup: the kernel lock is authoritative.
var ErrDaemonAlreadyRunning = errors.New("seata-agent daemon is already running")

// DaemonLock holds the same PID-file inode for the daemon's entire lifetime.
// The inode is intentionally preserved on Close so a waiting process cannot
// acquire an unlinked old inode while another process creates a new lock file.
type DaemonLock struct {
	mu   sync.Mutex
	file *os.File
}

// AcquireDaemonLock takes a nonblocking, process-shared exclusive PID lock.
// Its parent directory must already exist and be owned and writable only by the
// current user, as prepared by the zero-configuration bootstrap.
func AcquireDaemonLock(path string) (*DaemonLock, error) {
	directory, name, err := openRuntimeDirectory(path)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	file, err := openOwnedRuntimeFile(int(directory.Fd()), name, path)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrDaemonAlreadyRunning
		}
		return nil, fmt.Errorf("lock daemon PID: %w", err)
	}
	lock := &DaemonLock{file: file}
	// Do not alter the existing owner's PID before successfully taking its lock.
	if err = file.Chmod(0600); err == nil {
		err = file.Truncate(0)
	}
	if err == nil {
		_, err = file.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	if err == nil {
		err = file.Sync()
	}
	if err == nil {
		err = directory.Sync()
	}
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("persist daemon PID: %w", err)
	}
	return lock, nil
}

// Close releases the kernel lock without unlinking or replacing its inode.
func (lock *DaemonLock) Close() error {
	if lock == nil {
		return nil
	}
	lock.mu.Lock()
	defer lock.mu.Unlock()
	if lock.file == nil {
		return nil
	}
	err := unix.Flock(int(lock.file.Fd()), unix.LOCK_UN)
	closeErr := lock.file.Close()
	lock.file = nil
	return errors.Join(err, closeErr)
}

// RuntimeMetadata publishes addresses only after their listeners are bound.
type RuntimeMetadata struct {
	PID                int       `json:"pid"`
	UDSSocket          string    `json:"uds_socket"`
	TCWireAddress      string    `json:"tc_wire_addr"`
	HTTPConsoleAddress string    `json:"http_console_addr"`
	StartedAt          time.Time `json:"started_at"`
}

// WriteRuntimeMetadata atomically replaces the complete runtime document. Both
// the new file and its directory entry are synced before returning success.
func WriteRuntimeMetadata(path string, metadata RuntimeMetadata) error {
	if metadata.PID <= 0 {
		return errors.New("runtime metadata requires a positive PID")
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("encode daemon metadata: %w", err)
	}
	encoded = append(encoded, '\n')
	return withRuntimeMetadataLock(path, func(directory *os.File, name string) error {
		if _, err := inspectRuntimeFile(int(directory.Fd()), name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		temporary := "." + name + ".tmp-" + hex.EncodeToString(random[:])
		fd, err := unix.Openat(int(directory.Fd()), temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			return fmt.Errorf("create daemon metadata: %w", err)
		}
		file := os.NewFile(uintptr(fd), temporary)
		defer unix.Unlinkat(int(directory.Fd()), temporary, 0)
		if _, err = file.Write(encoded); err == nil {
			err = file.Sync()
		}
		closeErr := file.Close()
		if err = errors.Join(err, closeErr); err != nil {
			return fmt.Errorf("persist daemon metadata: %w", err)
		}
		// Recheck after writing the temporary file; an untrusted symlink is
		// rejected even though rename itself would not follow its target.
		if _, err = inspectRuntimeFile(int(directory.Fd()), name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err = unix.Renameat(int(directory.Fd()), temporary, int(directory.Fd()), name); err != nil {
			return fmt.Errorf("publish daemon metadata: %w", err)
		}
		return directory.Sync()
	})
}

// RemoveRuntimeMetadata removes only the document published by the given PID.
// Writers and removers share a stable lock inode, so cleanup of an old daemon
// cannot delete metadata concurrently published by its replacement.
func RemoveRuntimeMetadata(path string, pid int) error {
	if pid <= 0 {
		return errors.New("runtime metadata cleanup requires a positive PID")
	}
	return withRuntimeMetadataLock(path, func(directory *os.File, name string) error {
		if _, err := inspectRuntimeFile(int(directory.Fd()), name); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), name)
		defer file.Close()
		var stat unix.Stat_t
		if err = unix.Fstat(fd, &stat); err != nil {
			return err
		}
		if err = validateRuntimeFile(&stat); err != nil {
			return err
		}
		content, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
		if err != nil {
			return fmt.Errorf("read daemon metadata for cleanup: %w", err)
		}
		if len(content) > 64<<10 {
			return errors.New("daemon metadata exceeds 64 KiB")
		}
		var metadata RuntimeMetadata
		if err = json.Unmarshal(content, &metadata); err != nil {
			return fmt.Errorf("read daemon metadata for cleanup: %w", err)
		}
		if metadata.PID != pid {
			return nil
		}
		if err = unix.Unlinkat(int(directory.Fd()), name, 0); err != nil {
			return fmt.Errorf("remove daemon metadata: %w", err)
		}
		return directory.Sync()
	})
}

func withRuntimeMetadataLock(path string, fn func(*os.File, string) error) error {
	directory, name, err := openRuntimeDirectory(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	file, err := openOwnedRuntimeFile(int(directory.Fd()), "."+name+".lock", path+".lock")
	if err != nil {
		return err
	}
	defer file.Close()
	if err = unix.Flock(int(file.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	defer unix.Flock(int(file.Fd()), unix.LOCK_UN)
	if err = file.Chmod(0600); err != nil {
		return err
	}
	return fn(directory, name)
}

func openRuntimeDirectory(path string) (*os.File, string, error) {
	if path == "" || filepath.Base(path) == "." || filepath.Base(path) == string(filepath.Separator) {
		return nil, "", errors.New("runtime file path is required")
	}
	dir := filepath.Dir(path)
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open runtime directory: %w", err)
	}
	file := os.NewFile(uintptr(fd), dir)
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err != nil {
		_ = file.Close()
		return nil, "", err
	}
	if stat.Uid != uint32(os.Getuid()) || stat.Mode&0022 != 0 {
		_ = file.Close()
		return nil, "", errors.New("runtime directory must be owned by the current user and not writable by others")
	}
	return file, filepath.Base(path), nil
}

func openOwnedRuntimeFile(directory int, name, path string) (*os.File, error) {
	fd, err := unix.Openat(directory, name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, fmt.Errorf("open runtime file: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err = validateRuntimeFile(&stat); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func inspectRuntimeFile(directory int, name string) (*unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstatat(directory, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	if err := validateRuntimeFile(&stat); err != nil {
		return nil, err
	}
	return &stat, nil
}

func validateRuntimeFile(stat *unix.Stat_t) error {
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Getuid()) || stat.Nlink != 1 {
		return errors.New("runtime file must be an owned regular file with a single link")
	}
	return nil
}
