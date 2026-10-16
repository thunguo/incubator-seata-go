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
	"bytes"
	"context"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	seatalog "seata.apache.org/seata-go/v2/pkg/util/log"
)

func TestNearestRankRetainsOriginalRawOrder(t *testing.T) {
	samples := make([]float64, 100)
	for index := range samples {
		samples[index] = float64(100 - index)
	}
	original := append([]float64(nil), samples...)
	result := summarize(samples)
	if result.Count != 100 || result.P50 != 50 || result.P99 != 99 || result.Min != 1 || result.Max != 100 {
		t.Fatalf("incorrect nearest-rank statistics: %+v", result)
	}
	if !reflect.DeepEqual(samples, original) || !reflect.DeepEqual(result.Samples, original) {
		t.Fatal("summary reordered observations instead of retaining acquisition order")
	}
	one := summarize([]float64{3.5})
	if one.P50 != 3.5 || one.P99 != 3.5 {
		t.Fatal(one)
	}
}

func TestProductionPipelinePerformsDurableWorkAndClosesUDS(t *testing.T) {
	seatalog.Init()
	root, err := os.MkdirTemp("/tmp", "seata-probe-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var diagnostics bytes.Buffer
	result, err := collect(ctx, root, 2, &diagnostics)
	if err != nil {
		t.Fatalf("production pipeline: %v\n%s", err, diagnostics.String())
	}
	expected := map[string]int{"uds_list_us": 20, "uds_begin_commit_us": 2, "git_capture_cold_ms": 2, "git_capture_warm_ms": 2, "git_restore_ms": 2, "loop_check_us": 20, "loop_durable_denial_ms": 2, "deadlock_dfs_us": 20}
	if len(result.Metrics) != len(expected) {
		t.Fatal(result.Metrics)
	}
	for name, count := range expected {
		metric := result.Metrics[name]
		if metric.Count != count || len(metric.Samples) != count {
			t.Fatalf("%s observations: %+v", name, metric)
		}
		for _, sample := range metric.Samples {
			if sample <= 0 || math.IsInf(sample, 0) || math.IsNaN(sample) {
				t.Fatalf("%s invalid real observation: %v", name, sample)
			}
		}
		if metric.P50 < metric.Min || metric.P99 < metric.P50 || metric.P99 > metric.Max {
			t.Fatalf("%s invalid quantiles: %+v", name, metric)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "probe.sock")); !os.IsNotExist(err) {
		t.Fatalf("probe retained UDS listener: %v", err)
	}
	count := 0
	err = filepath.Walk(filepath.Join(root, "workspace"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			count++
			if info.Size() != 4096 {
				t.Errorf("workspace was not restored: %s %d", path, info.Size())
			}
		}
		return nil
	})
	if err != nil || count != 6 {
		t.Fatalf("workload content not restored: files=%d err=%v", count, err)
	}
}

func TestOutputIsPrivateAtomicAndRejectsSymlinks(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "metrics.json")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	payload := []byte("{\"version\":1}\n")
	if err := writeOutput(path, payload); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private output: %v %v", info, err)
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(actual, payload) {
		t.Fatalf("output bytes: %q %v", actual, err)
	}
	link := filepath.Join(directory, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := writeOutput(link, []byte("overwritten")); err == nil {
		t.Fatal("symlink output accepted")
	}
	actual, _ = os.ReadFile(path)
	if !bytes.Equal(actual, payload) {
		t.Fatal("symlink target overwritten")
	}
}

func TestInvalidCLIProducesNoMeasurementJSON(t *testing.T) {
	for _, arguments := range [][]string{{"--samples", "0"}, {"--samples", "-1"}, {"--samples", "10001"}, {"--samples", "1", "unexpected"}} {
		var stdout, stderr bytes.Buffer
		if code := run(arguments, &stdout, &stderr); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("invalid arguments %v: code=%d stdout=%q stderr=%q", arguments, code, stdout.String(), stderr.String())
		}
	}
}
