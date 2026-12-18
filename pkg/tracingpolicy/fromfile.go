// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package tracingpolicy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

// FromFile loads a CRD object from a YAML file at the given path.
func FromFile(path string) (TracingPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return FromYAML(string(data))
}

// FromFileAll loads every policy from a multi-document YAML file. A bad
// document fails the whole file.
func FromFileAll(path string) ([]TracingPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return fromYAMLAll(data)
}

func fromYAMLAll(data []byte) ([]TracingPolicy, error) {
	rd := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
	var tps []TracingPolicy
	for i := 1; ; i++ {
		doc, err := rd.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		var v any
		if err := yaml.Unmarshal(doc, &v); err == nil && v == nil {
			continue
		}
		tp, err := FromYAML(string(doc))
		if err != nil {
			return nil, fmt.Errorf("YAML document %d: %w", i, err)
		}
		tps = append(tps, tp)
	}
	if len(tps) == 0 {
		return nil, errors.New("no policy found")
	}
	return tps, nil
}
