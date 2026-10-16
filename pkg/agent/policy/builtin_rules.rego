# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

package seata.agent.guardrails

default allow = true

# System commands are evaluated case-insensitively, including flag variants.
deny_reasons["Destructive filesystem or system command prohibited"] {
    input.tool_name == "exec_shell"
    cmd := lower(input.forward_args.command)
    regex.match(`(^|[\s;&|/])(rm\s+(-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|(-[a-z]*r[a-z]*|--recursive)\s+(-[a-z]*f[a-z]*|--force)|(-[a-z]*f[a-z]*|--force)\s+(-[a-z]*r[a-z]*|--recursive))\s+(--\s+)?["']?[/~]|mkfs([.a-z0-9_-]*)(\s|$)|dd\s+if=|chmod\s+-r\s+777\s+/)`, cmd)
}

# The fork-bomb syntax contains regular-expression metacharacters.
deny_reasons["Destructive filesystem or system command prohibited"] {
    input.tool_name == "exec_shell"
    regex.match(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`, input.forward_args.command)
}

# Only deferred L3 confirmation has a human-approval fence. A flag on a
# phase-one Saga, read or shell tool cannot authorize immediate external I/O.
external_action {
    input.level == 5
}

external_action {
    input.level != 1
    regex.match(`^(send|transfer|pay|publish|upload|post|notify|push)(_|$)`, lower(input.tool_name))
}

external_action {
    input.level != 1
    lower(input.tool_name) == "exec_shell"
}

risk_taint {
    input.session_taints[_] == "TAINT_CONFIDENTIAL"
}

risk_taint {
    input.session_taints[_] == "TAINT_UNTRUSTED_EXT"
}

permitted_tainted_action {
    input.level == 5
    input.human_approved
}

permitted_tainted_action {
    input.level == 5
    input.may_stage_approval
}

deny_reasons["Taint Exfiltration Blocked: confidential or untrusted context requires an explicit deferred human approval before external execution"] {
    external_action
    risk_taint
    not permitted_tainted_action
}

allow = false {
    count(deny_reasons) > 0
}
