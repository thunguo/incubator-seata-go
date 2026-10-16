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

package celutil

import (
	"encoding/json"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
)

func TestJSONValuePreservesNestedValuesAndLargeIntegers(t *testing.T) {
	env, err := cel.NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	ast, issues := env.Compile(`{"nested": [{"id":9007199254740993, "yes":true, "none":null}], "empty":{}}`)
	if issues.Err() != nil {
		t.Fatal(issues.Err())
	}
	program, err := env.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	value, _, err := program.Eval(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := JSONValue(value)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"empty":{},"nested":[{"id":9007199254740993,"none":null,"yes":true}]}` {
		t.Fatal(string(encoded))
	}
}

func TestJSONValueRejectsUnknownErrorsAndNonStringMapKeys(t *testing.T) {
	for _, value := range []string{`{1:"wrong-key"}`, `double("NaN")`} {
		env, err := cel.NewEnv()
		if err != nil {
			t.Fatal(err)
		}
		ast, issues := env.Compile(value)
		if issues.Err() != nil {
			t.Fatal(issues.Err())
		}
		program, err := env.Program(ast)
		if err != nil {
			t.Fatal(err)
		}
		result, _, err := program.Eval(map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = JSONValue(result); err == nil {
			t.Fatalf("accepted %s", value)
		}
	}
	if _, err := JSONValue(types.NewErr("no value")); err == nil {
		t.Fatal("accepted error")
	}
}
