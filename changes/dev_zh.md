<!--
 Licensed to the Apache Software Foundation (ASF) under one or more
 contributor license agreements.  See the NOTICE file distributed with
 this work for additional information regarding copyright ownership.
 The ASF licenses this file to You under the Apache License, Version 2.0
 (the "License"); you may not use this file except in compliance with
 the License.  You may obtain a copy of the License at

     http://www.apache.org/licenses/LICENSE-2.0

 Unless required by applicable law or agreed to in writing, software
 distributed under the License is distributed on an "AS IS" BASIS,
 WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 See the License for the specific language governing permissions and
 limitations under the License.
 -->

### Development notes


### dev version

Seata-go is an open-source distributed transaction solution providing high-performance, easy-to-use distributed transaction services.

This version includes the following changes:

### feature:

- [[#123](https://github.com/apache/incubator-seata-go/pull/123)] Add a two-phase transaction API and Dubbo integration.
- Support registering autoCommit statements as XA branches in global transactions: register and prepare each autoCommit statement separately as a complete XA branch (N autoCommit statements create N branches in TC). Parameterized statements, for which the default go-sql-driver DSN returns `driver.ErrSkip`, fall back to Prepare+Exec within the branch so execution still completes inside that branch.
- Support PostgreSQL XA through the pgx driver.
- [[#1130](https://github.com/apache/incubator-seata-go/issues/1130)] Support composite and mixed primary keys for MySQL multi-value INSERT in AT mode.

### bugfix:

- [[#904](https://github.com/apache/incubator-seata-go/issues/904)] Fix "busy buffer" / "driver: bad connection" when another statement follows `SELECT ... FOR UPDATE` under XA autoCommit: defer branch commit (XA END + XA PREPARE) until the query rows are closed.
- [[#130](https://github.com/apache/incubator-seata-go/pull/130)] Fix Getty sessions closing automatically.
- Fix `loadbalance.Select()` silently falling back to random load balancing when `load-balance.type` is `ConsistentHashLoadBalance` / `LeastActiveLoadBalance`: both strategies were already implemented and accepted by configuration, but the dispatch `switch` lacked their cases.
- [[#1073](https://github.com/apache/incubator-seata-go/issues/1073)] Fix issues exposed once these two strategies became reachable: extracting the load-balancing key from the whole `RpcMessage` instead of its body pinned all requests to one TC under consistent hashing; `rpc.Status.GetActive` / `GetTotal` read in-flight counters without `sync/atomic`; the hash ring remained empty if the first selection had no session, and keys beyond the last virtual node did not wrap to the start.

### optimize:

- [[#125](https://github.com/apache/incubator-seata-go/pull/125)] Improve resourceManagerApi and tccResource functionality.

### test:

- [[#xxx](https://github.com/apache/incubator-seata-go/pull/xxx)] Add unit tests for xxx.


### docs:

  - [[#1179](https://github.com/apache/incubator-seata-go/issues/1179)] Fix the README installation command to use the `/v2` module path (`go get seata.apache.org/seata-go/v2@latest`) and correct broken release/issue/PR template links.

### contributors:

Thank you to the following contributors for their code contributions. Please report any unintentional omissions.

- [slievrly](https://github.com/slievrly)

We also thank the community for its many valuable issues and suggestions.
