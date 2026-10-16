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

// Package celutil converts deterministic CEL results to ordinary JSON values.
package celutil

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
)

// JSONValue recursively normalizes maps and lists. CEL's native interface
// conversion can retain map[ref.Val]ref.Val on some Go versions, which is not a
// JSON object. Integer values remain exact until the actual JSON encoding.
func JSONValue(value ref.Val) (any, error) {
	budget := 1 << 20
	return jsonValue(value, 0, &budget)
}

func jsonValue(value ref.Val, depth int, budget *int) (any, error) {
	if depth > 128 || *budget <= 0 {
		return nil, errors.New("CEL result exceeds JSON conversion limits")
	}
	*budget--
	if value == nil || types.IsError(value) || types.IsUnknown(value) {
		return nil, errors.New("CEL result is not a deterministic JSON value")
	}
	switch v := value.(type) {
	case traits.Mapper:
		result := map[string]any{}
		iterator := v.Iterator()
		for iterator.HasNext() == types.True {
			key := iterator.Next()
			text, ok := key.(types.String)
			if !ok {
				return nil, errors.New("CEL JSON object keys must be strings")
			}
			item, found := v.Find(key)
			if !found {
				return nil, errors.New("CEL object key has no deterministic value")
			}
			converted, err := jsonValue(item, depth+1, budget)
			if err != nil {
				return nil, err
			}
			result[string(text)] = converted
		}
		return result, nil
	case traits.Lister:
		result := []any{}
		iterator := v.Iterator()
		for iterator.HasNext() == types.True {
			converted, err := jsonValue(iterator.Next(), depth+1, budget)
			if err != nil {
				return nil, err
			}
			result = append(result, converted)
		}
		return result, nil
	case types.String:
		return string(v), nil
	case types.Bool:
		return bool(v), nil
	case types.Int:
		return int64(v), nil
	case types.Uint:
		return uint64(v), nil
	case types.Double:
		number := float64(v)
		if math.IsNaN(number) || math.IsInf(number, 0) {
			return nil, errors.New("CEL JSON number must be finite")
		}
		return number, nil
	case types.Null:
		return nil, nil
	case types.Bytes:
		return []byte(v), nil
	case types.Timestamp:
		return v.Time.Format(time.RFC3339Nano), nil
	case types.Duration:
		return v.Duration.String(), nil
	default:
		return nil, fmt.Errorf("unsupported CEL JSON value type %s", value.Type().TypeName())
	}
}
