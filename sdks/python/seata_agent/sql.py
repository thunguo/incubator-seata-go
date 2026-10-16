# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Transactional SQL always executes in the daemon's configured datasource."""

import json

from .errors import SeataToolDeniedError
from .pb import agent_tx_pb2 as pb


class TransactionalSQL:
    def __init__(self, client):
        self.client = client

    def execute(self, dsn_name, statement, bind_args=(), *, step_index=None):
        return self._dispatch(dsn_name, statement, bind_args, False, step_index)

    def query(self, dsn_name, statement, bind_args=(), *, step_index=None):
        return self._dispatch(dsn_name, statement, bind_args, True, step_index)

    def _dispatch(self, dsn_name, statement, bind_args, is_query, step_index):
        def execute():
            return self._execute(dsn_name, statement, bind_args, is_query, step_index)

        return self.client._dispatch_tool(execute)

    async def _execute(self, dsn_name, statement, bind_args, is_query, step_index):
        tx = self.client._require_transaction()
        async with tx.execution_lock:
            tx.ensure_active()
            step = tx.reserve_step(step_index=step_index)
            try:
                result = await self.client._rpc(
                    "ExecuteTransactionalSQL",
                    pb.TransactionalSQLRequest(
                        xid=tx.xid,
                        session_id=self.client.session_id,
                        step_index=step,
                        dsn_name=dsn_name,
                        sql_statement=statement,
                        bind_args_json=[
                            json.dumps(arg, allow_nan=False, separators=(",", ":"))
                            for arg in bind_args
                        ],
                        is_query=is_query,
                    ),
                )
            except Exception as exc:
                tx.abort(exc)
                raise
            tx.last_branch_id = result.branch_id
            if not result.branch_id:
                tx.abort(SeataToolDeniedError("SQL execution returned no durable branch"))
                raise tx.failure
            return result
