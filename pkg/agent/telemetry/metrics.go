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

// Package telemetry exposes bounded operation metrics and durable transaction state.
package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	bolt "go.etcd.io/bbolt"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

type Metrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
	inFlight *prometheus.GaugeVec
	tracer   trace.Tracer
	handler  http.Handler
}

// New uses a private registry so independent daemon instances and tests never
// collide with application collectors. Durable gauges are read on each scrape.
func New(c *coordinator.Coordinator) *Metrics {
	m := &Metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "seata_agent_rpc_requests_total", Help: "Completed agent operations."}, []string{"operation", "outcome"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "seata_agent_rpc_duration_seconds", Help: "Agent operation duration in seconds.", Buckets: prometheus.DefBuckets}, []string{"operation"}),
		inFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "seata_agent_rpc_in_flight", Help: "Agent operations currently executing."}, []string{"operation"}),
		tracer:   otel.Tracer("seata.apache.org/seata-go/agent"),
	}
	registry := prometheus.NewRegistry()
	registry.MustRegister(m.requests, m.duration, m.inFlight, newDurableCollector(c))
	m.handler = promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
	return m
}

func (m *Metrics) Handler() http.Handler { return m.handler }

func boundedOperation(operation string) string {
	switch operation {
	case "BeginTransaction", "RenewTransactionLease", "CommitTransaction", "RollbackTransaction", "InterceptToolPreExecute", "ReportToolPostExecute", "ExecuteTransactionalSQL", "RegisterSecurityClaim", "ListTransactions", "ResolveStagedApproval", "ReplayDeadLetterBranch", "EstablishCallbackStream":
		return operation
	default:
		return "Other"
	}
}

// Start never attaches request values, transaction IDs, or error text to spans
// or metric labels. The returned completion callback is safe to invoke once or
// repeatedly, including from competing cancellation/completion paths.
func (m *Metrics) Start(ctx context.Context, operation string) (context.Context, func(error)) {
	operation = boundedOperation(operation)
	ctx, span := m.tracer.Start(ctx, "agent."+operation, trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(attribute.String("rpc.operation", operation)))
	started := time.Now()
	m.inFlight.WithLabelValues(operation).Inc()
	var once sync.Once
	return ctx, func(err error) {
		once.Do(func() {
			outcome := "ok"
			if err != nil {
				outcome = "error"
				span.SetStatus(codes.Error, "operation failed")
			}
			span.SetAttributes(attribute.String("rpc.outcome", outcome))
			m.requests.WithLabelValues(operation, outcome).Inc()
			m.duration.WithLabelValues(operation).Observe(time.Since(started).Seconds())
			m.inFlight.WithLabelValues(operation).Dec()
			span.End()
		})
	}
}

type durableCollector struct {
	c                                   *coordinator.Coordinator
	transactions, branches, staged      *prometheus.Desc
	locks, deadLetters, collectionError *prometheus.Desc
}

func newDurableCollector(c *coordinator.Coordinator) *durableCollector {
	return &durableCollector{
		c:               c,
		transactions:    prometheus.NewDesc("seata_agent_transactions", "Durable global transactions by state.", []string{"status"}, nil),
		branches:        prometheus.NewDesc("seata_agent_branches", "Durable agent branches by level and state.", []string{"level", "status"}, nil),
		staged:          prometheus.NewDesc("seata_agent_staged_actions", "Encrypted staged actions by approval state.", []string{"approval"}, nil),
		locks:           prometheus.NewDesc("seata_agent_global_locks", "Durable global lock entries.", nil, nil),
		deadLetters:     prometheus.NewDesc("seata_agent_dead_letter_branches", "Durable dead letter branches by operation.", []string{"operation"}, nil),
		collectionError: prometheus.NewDesc("seata_agent_store_scrape_error", "One when the durable state snapshot could not be read.", nil, nil),
	}
}

func (d *durableCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range []*prometheus.Desc{d.transactions, d.branches, d.staged, d.locks, d.deadLetters, d.collectionError} {
		ch <- desc
	}
}

func globalStatus(value string) string {
	switch value {
	case tc.StatusBegin, tc.StatusCommitting, tc.StatusAwaitingApproval, tc.StatusCommitRetrying, tc.StatusCommitted, tc.StatusRollbacking, tc.StatusRollbackRetrying, tc.StatusRollbacked, tc.StatusDLQ:
		return value
	default:
		return "UNKNOWN"
	}
}

func (d *durableCollector) Collect(ch chan<- prometheus.Metric) {
	transactions := map[string]float64{}
	branches := map[[2]string]float64{}
	staged := map[string]float64{"pending": 0, "approved": 0, "rejected": 0, "not_required": 0}
	dlq := map[string]float64{"commit": 0, "rollback": 0, "other": 0}
	var locks float64
	err := errors.New("coordinator store unavailable")
	if d.c != nil && d.c.Store != nil {
		err = d.c.Store.View(func(tx *bolt.Tx) error {
			for _, bucketName := range []string{store.BucketGlobalSessions, store.BucketBranchControl, store.BucketStagedActions, store.BucketDLQ, store.BucketGlobalLocks} {
				bucket := tx.Bucket([]byte(bucketName))
				if bucket == nil {
					return errors.New("durable state bucket unavailable")
				}
				if err := bucket.ForEach(func(_, value []byte) error {
					switch bucketName {
					case store.BucketGlobalSessions:
						var record tc.GlobalSession
						if err := json.Unmarshal(value, &record); err != nil {
							return err
						}
						transactions[globalStatus(record.Status)]++
					case store.BucketBranchControl:
						var record store.BranchControlRecord
						if err := json.Unmarshal(value, &record); err != nil {
							return err
						}
						branches[[2]string{record.Level.String(), record.Status.String()}]++
					case store.BucketStagedActions:
						var record store.StagedActionRecord
						if err := json.Unmarshal(value, &record); err != nil {
							return err
						}
						state := "not_required"
						switch {
						case record.Rejected:
							state = "rejected"
						case record.Approved:
							state = "approved"
						case record.RequireHumanApproval:
							state = "pending"
						}
						staged[state]++
					case store.BucketDLQ:
						var record store.DLQRecord
						if err := json.Unmarshal(value, &record); err != nil {
							return err
						}
						operation := record.Operation
						if operation != "commit" && operation != "rollback" {
							operation = "other"
						}
						dlq[operation]++
					case store.BucketGlobalLocks:
						locks++
					}
					return nil
				}); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err != nil {
		ch <- prometheus.MustNewConstMetric(d.collectionError, prometheus.GaugeValue, 1)
		return
	}
	ch <- prometheus.MustNewConstMetric(d.collectionError, prometheus.GaugeValue, 0)
	for _, state := range []string{tc.StatusBegin, tc.StatusCommitting, tc.StatusAwaitingApproval, tc.StatusCommitRetrying, tc.StatusCommitted, tc.StatusRollbacking, tc.StatusRollbackRetrying, tc.StatusRollbacked, tc.StatusDLQ, "UNKNOWN"} {
		ch <- prometheus.MustNewConstMetric(d.transactions, prometheus.GaugeValue, transactions[state], state)
	}
	for level := taxonomy.L0ReadOnly; level <= taxonomy.L3DeferredTCC; level++ {
		for state := taxonomy.StatusInit; state <= taxonomy.StatusDLQExhausted; state++ {
			key := [2]string{level.String(), state.String()}
			ch <- prometheus.MustNewConstMetric(d.branches, prometheus.GaugeValue, branches[key], key[0], key[1])
			delete(branches, key)
		}
	}
	for key, count := range branches {
		ch <- prometheus.MustNewConstMetric(d.branches, prometheus.GaugeValue, count, key[0], key[1])
	}
	for state, count := range staged {
		ch <- prometheus.MustNewConstMetric(d.staged, prometheus.GaugeValue, count, state)
	}
	ch <- prometheus.MustNewConstMetric(d.locks, prometheus.GaugeValue, locks)
	for operation, count := range dlq {
		ch <- prometheus.MustNewConstMetric(d.deadLetters, prometheus.GaugeValue, count, operation)
	}
}
