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

"""Apply a completed daemon rewind to caller-owned conversation history."""

from .errors import SeataError


def system_message(xml):
    return {"role": "system", "content": xml}


def apply_rewind(messages, payload, message_factory=None):
    if not payload or not payload.formatted_xml_prompt:
        raise SeataError("completed rollback did not include rewind memory")
    if messages is None:
        return
    index = payload.restore_to_message_index
    if index < 0 or index > len(messages):
        raise SeataError("rewind checkpoint is outside the supplied message history")
    message = (message_factory or system_message)(payload.formatted_xml_prompt)
    # Construct first, then replace in one operation; a factory error must not
    # leave the caller with a partially truncated conversation.
    messages[:] = [*messages[:index], message]
