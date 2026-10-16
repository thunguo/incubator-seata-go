<!--
  ~ Licensed to the Apache Software Foundation (ASF) under one or more
  ~ contributor license agreements.  See the NOTICE file distributed with
  ~ this work for additional information regarding copyright ownership.
  ~ The ASF licenses this file to You under the Apache License, Version 2.0
  ~ (the "License"); you may not use this file except in compliance with
  ~ the License.  You may obtain a copy of the License at
  ~
  ~     http://www.apache.org/licenses/LICENSE-2.0
  ~
  ~ Unless required by applicable law or agreed to in writing, software
  ~ distributed under the License is distributed on an "AS IS" BASIS,
  ~ WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  ~ See the License for the specific language governing permissions and
  ~ limitations under the License.
-->

# seata saga

Three usage approaches are planned:

- JSON definitions executed by the state machine engine
   link: statemachine_engine#Start
- stream builder
    stateMachine.serviceTask().build().Start
- Two-phase Saga, used similarly to TCC

The first two approaches use the [statemachine](statemachine) engine; the third is largely independent.


The state machine implementation is in the `statemachine` package.
Its [statelang](statemachine%2Fstatelang) package parses state machine definitions, with JSON parsing currently implemented. See the state machine language documentation:
https://seata.io/docs/user/mode/saga

The entry point for executing JSON state machines is [statemachine_engine.go](statemachine%2Fengine%2Fstatemachine_engine.go).

The engine packages have the following roles:

- `events`: event and event bus implementations for event-driven Saga processing.
- `expr`: expression declaration, parsing, and evaluation.
- `invoker`: interfaces such as `ServiceInvoker` and `ScriptInvoker`, task invocation management, and execution, including HTTP invocation.
- `process_ctrl`: state machine processing, including context, execution, and event flow.
- `sequence`: distributed IDs.
- `store`: state machine storage interfaces and implementations.
- `status_decision`: state machine status decisions.



