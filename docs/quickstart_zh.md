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

# Seata-go quick start

## Prerequisites

- Go >= 1.20
- Java >= 8
- MySQL >= 8.0

### Start Seata Server from a binary distribution

1. Download and extract a binary distribution from the official [Seata Server release history](https://seata.apache.org/zh-cn/release-history/seata-server/).
2. Change to the extracted Seata Server directory.
3. Start the server in `file` storage mode:

```bash
sh ./seata-server/bin/seata-server.sh -p 8091 -h 127.0.0.1 -m file
```

> - `-p 8091`: Sets the Seata Server port.
> - `-h 127.0.0.1`: Sets the server's registration or advertised address.
> - `-m file`: Stores transaction logs in `file` mode, suitable for a local quick start.

4. Confirm that Seata Server started successfully and is listening on `127.0.0.1:8091`.

### Start Seata Server with Docker

1. Pull the image from the official [`apache/seata-server`](https://hub.docker.com/r/apache/seata-server) repository on Docker Hub:

```bash
docker pull apache/seata-server:<seata-version>
```

2. Start a container from the image:

```bash
docker run --name seata-server \
  -p 8091:8091 \
  -e STORE_MODE=file \
  apache/seata-server:<seata-version>
```

> If Docker has limited memory and startup reports `There is insufficient memory for the Java Runtime Environment to continue` or `Cannot allocate memory`, explicitly lower the JVM heap size, for example:
>
> ```bash
> docker run --name seata-server \
>   -p 8091:8091 \
>   -e STORE_MODE=file \
>   -e JVM_XMS=512m \
>   -e JVM_XMX=512m \
>   apache/seata-server:<seata-version>
> ```
>
> Add `-d` to run the container in the background.

3. Check the startup logs to confirm that the server is ready:

```bash
docker logs -f seata-server
```

4. Confirm that the client can reach `127.0.0.1:8091`.

To switch Seata Server to Nacos or another registry later, update its `registry.conf` or `application.yaml` as appropriate.

For a Nacos deployment, Seata Server 1.4.x usually stores its server configuration in `registry.conf`, for example:

```hocon
registry {
  type = "nacos"
  nacos {
    application = "seata-server"
    serverAddr = "127.0.0.1:8848"
    group = "SEATA_GROUP"
    namespace = ""
    cluster = "default"
    username = ""
    password = ""
  }
}

config {
  type = "nacos"
  nacos {
    serverAddr = "127.0.0.1:8848"
    group = "SEATA_GROUP"
    namespace = ""
    username = ""
    password = ""
  }
}
```

> `registry.conf`: See the official parameter reference and Nacos configuration center example: [Parameter configuration](https://seata.apache.org/zh-cn/docs/user/configurations) · [Nacos configuration center](https://seata.apache.org/zh-cn/docs/user/configuration/nacos/)

For Nacos deployments, Seata Server 1.5.0 and later usually use `application.yaml` for server configuration:

```yaml
seata:
  registry:
    type: nacos
    nacos:
      application: seata-server
      server-addr: 127.0.0.1:8848
      group: SEATA_GROUP
      namespace: ""
      cluster: default
      username: ""
      password: ""
  config:
    type: nacos
    nacos:
      server-addr: 127.0.0.1:8848
      group: SEATA_GROUP
      namespace: ""
      data-id: seataServer.properties
      username: ""
      password: ""
```

> `application.yaml`: See the official parameter reference and Nacos registry example: [Parameter configuration](https://seata.apache.org/zh-cn/docs/user/configurations) · [Nacos registry](https://seata.apache.org/zh-cn/docs/user/registry/nacos/)

`seatago.yml` is this repository's Seata Go client configuration file. It configures the client registry, transaction group, and service addresses. For example:

```yaml
seata:
  application-id: quickstart-demo
  tx-service-group: default_tx_group
  data-source-proxy-mode: AT

  service:
    vgroup-mapping:
      default_tx_group: default
    grouplist:
      default: 127.0.0.1:8091

  registry:
    type: file

  client:
    tm:
      default-global-transaction-timeout: 60s
    rm:
      lock:
        retry-interval: 30s
        retry-times: 10
        retry-policy-branch-rollback-on-conflict: true
    undo:
      log-serialization: json
      log-table: undo_log
      only-care-update-columns: true

  tcc:
    fence:
      enable: false
```

See the configuration structure and complete example:

- `seatago.yml`: [Configuration structure](../pkg/client/config.go) · [Complete example](../testdata/conf/seatago.yml)

## Quick integration

Install the dependency:

```bash
go get seata.apache.org/seata-go/v2@latest
```

Initialize the Seata client:

```go
package main

import (
	"context"

	"seata.apache.org/seata-go/v2/pkg/client"
	"seata.apache.org/seata-go/v2/pkg/tm"
)

func main() {
	// Initialize the Seata client.
	client.InitPath("./conf/seatago.yml")
	// Alternatively, set SEATA_GO_CONFIG_PATH=/path/to/your/seatago.yml first, then call:
	// client.Init()

	ctx := context.Background()

	// Use a distributed transaction.
	err := tm.WithGlobalTx(ctx, &tm.GtxConfig{Name: "my-tx"}, func(ctx context.Context) error {
		// Business logic.
		return nil
	})
	if err != nil {
		panic(err)
	}
}
```

## Example scenarios

### AT mode example

AT mode wraps business logic in `tm.WithGlobalTx(...)` and uses the `seata-at-mysql` driver for database access:

```go
import (
	"context"
	"database/sql"

	"seata.apache.org/seata-go/v2/pkg/tm"
)

db, err := sql.Open(
	"seata-at-mysql",
	"root:password@tcp(127.0.0.1:3306)/seata_demo?charset=utf8mb4&parseTime=True&multiStatements=true",
)
if err != nil {
	return err
}

ctx := context.Background()
err = tm.WithGlobalTx(ctx, &tm.GtxConfig{Name: "create-order"}, func(ctx context.Context) error {
	_, err := db.ExecContext(ctx,
		"UPDATE account SET balance = balance - ? WHERE user_id = ?",
		100,
		1,
	)
	return err
})
```

Before using AT mode, create the [undo_log](../testdata/sql/undo_log.sql) table in the business database.

> For a complete example, see the [AT mode example](https://github.com/apache/incubator-seata-go-samples/tree/main/at/basic).

### TCC mode example

TCC mode registers Try/Confirm/Cancel actions through `tcc.NewTCCServiceProxy(...)` and coordinates the global transaction with `tm.WithGlobalTx(...)`:

```go
proxy, err := tcc.NewTCCServiceProxy(&InventoryTCC{})
if err != nil {
	return err
}

return tm.WithGlobalTx(ctx, &tm.GtxConfig{Name: "inventory-tcc"}, func(ctx context.Context) error {
	_, err := proxy.Prepare(ctx, ReserveRequest{OrderID: 1001})
	return err
})
```

To enable fencing, set `seata.tcc.fence.enable: true` in `seatago.yml` and create the `tcc_fence_log` table.

> For a complete example, see the [TCC mode example](https://github.com/apache/incubator-seata-go-samples/tree/main/tcc/local).

### XA mode example

XA mode uses the same transaction entry point as AT mode.

For MySQL XA, switch the driver to `seata-xa-mysql`:

```go
db, err := sql.Open(
	"seata-xa-mysql",
	"root:password@tcp(127.0.0.1:3306)/seata_demo?charset=utf8mb4&parseTime=True&multiStatements=true",
)
```

For PostgreSQL XA, use the pgx-based `seata-xa-postgres` driver:

```go
db, err := sql.Open(
	"seata-xa-postgres",
	"postgres://postgres:password@127.0.0.1:5432/seata_demo?sslmode=disable",
)
```

> PostgreSQL XA relies on prepared transactions. Enable `max_prepared_transactions > 0` on the PostgreSQL server before use.

> For a complete example, see the [XA mode example](https://github.com/apache/incubator-seata-go-samples/tree/main/xa/basic).
