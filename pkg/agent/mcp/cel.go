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

package mcp

import (
	"errors"
	"sort"

	"github.com/google/cel-go/cel"
	exprpb "google.golang.org/genproto/googleapis/api/expr/v1alpha1"
)

// Normalize free manifest aliases in the AST rather than rewriting quoted data
// or comprehension variables that happen to be named args or result.
func sagaExpression(source string) (string, error) {
	if source == "" {
		return "", nil
	}
	env, err := cel.NewEnv()
	if err != nil {
		return "", err
	}
	ast, issues := env.Parse(source)
	if issues.Err() != nil {
		return "", issues.Err()
	}
	parsed, err := cel.AstToParsedExpr(ast)
	if err != nil {
		return "", err
	}
	type replacement struct{ before, after string }
	changes := make(map[int]replacement)
	var visit func(*exprpb.Expr, map[string]bool)
	visit = func(expression *exprpb.Expr, bound map[string]bool) {
		if expression == nil {
			return
		}
		if ident := expression.GetIdentExpr(); ident != nil && !bound[ident.Name] {
			before := ident.Name
			switch ident.Name {
			case "args":
				ident.Name = "forward_args"
			case "result":
				ident.Name = "forward_result"
			}
			if ident.Name != before {
				position, exists := parsed.SourceInfo.Positions[expression.Id]
				if exists {
					changes[int(position)] = replacement{before: before, after: ident.Name}
				}
			}
		}
		if selectExpr := expression.GetSelectExpr(); selectExpr != nil {
			visit(selectExpr.Operand, bound)
		}
		if call := expression.GetCallExpr(); call != nil {
			visit(call.Target, bound)
			for _, arg := range call.Args {
				visit(arg, bound)
			}
		}
		if list := expression.GetListExpr(); list != nil {
			for _, value := range list.Elements {
				visit(value, bound)
			}
		}
		if object := expression.GetStructExpr(); object != nil {
			for _, entry := range object.Entries {
				visit(entry.GetMapKey(), bound)
				visit(entry.Value, bound)
			}
		}
		if comprehension := expression.GetComprehensionExpr(); comprehension != nil {
			visit(comprehension.IterRange, bound)
			visit(comprehension.AccuInit, bound)
			inner := make(map[string]bool, len(bound)+2)
			for name := range bound {
				inner[name] = true
			}
			inner[comprehension.IterVar], inner[comprehension.AccuVar] = true, true
			visit(comprehension.LoopCondition, inner)
			visit(comprehension.LoopStep, inner)
			visit(comprehension.Result, inner)
		}
	}
	visit(parsed.GetExpr(), map[string]bool{})
	positions := make([]int, 0, len(changes))
	for position := range changes {
		positions = append(positions, position)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(positions)))
	runes := []rune(source)
	for _, position := range positions {
		change := changes[position]
		end := position + len([]rune(change.before))
		if position < 0 || end > len(runes) || string(runes[position:end]) != change.before {
			return "", errors.New("cannot normalize CEL source position")
		}
		updated := make([]rune, 0, len(runes)+len(change.after))
		updated = append(updated, runes[:position]...)
		updated = append(updated, []rune(change.after)...)
		updated = append(updated, runes[end:]...)
		runes = updated
	}
	return string(runes), nil
}

func sagaExpressions(source map[string]string) (map[string]string, error) {
	result := make(map[string]string, len(source))
	for key, expression := range source {
		normalized, err := sagaExpression(expression)
		if err != nil {
			return nil, err
		}
		result[key] = normalized
	}
	return result, nil
}
