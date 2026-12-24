// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package policymetrics

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/tetragon/pkg/observer"
	"github.com/cilium/tetragon/pkg/sensors"
	tuo "github.com/cilium/tetragon/pkg/testutils/observer"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

func Test_policyStatusCollector_Collect(t *testing.T) {
	expectedMetrics := func(disabled, enabled, err, load_error, partially_enabled, skipped int) io.Reader {
		return strings.NewReader(fmt.Sprintf(`# HELP tetragon_tracingpolicy_kernel_memory_bytes The amount of kernel memory in bytes used by policy's sensors non-shared BPF maps (memlock).
# TYPE tetragon_tracingpolicy_kernel_memory_bytes gauge
tetragon_tracingpolicy_kernel_memory_bytes{policy="pizza", policy_domain="static", policy_namespace=""} 0
tetragon_tracingpolicy_kernel_memory_bytes{policy="pizza", policy_domain="grpc", policy_namespace=""} 0
tetragon_tracingpolicy_kernel_memory_bytes{policy="amazing-one", policy_domain="static", policy_namespace=""} 0
tetragon_tracingpolicy_kernel_memory_bytes{policy="amazing-one", policy_domain="static", policy_namespace="default"} 0
tetragon_tracingpolicy_kernel_memory_bytes{policy="amazing-one", policy_domain="static", policy_namespace="kube-system"} 0
tetragon_tracingpolicy_kernel_memory_bytes{policy="salad", policy_domain="static", policy_namespace=""} 0
# HELP tetragon_tracingpolicy_loaded The number of loaded tracing policy by state.
# TYPE tetragon_tracingpolicy_loaded gauge
tetragon_tracingpolicy_loaded{state="disabled"} %d
tetragon_tracingpolicy_loaded{state="enabled"} %d
tetragon_tracingpolicy_loaded{state="error"} %d
tetragon_tracingpolicy_loaded{state="load_error"} %d
tetragon_tracingpolicy_loaded{state="partially_enabled"} %d
tetragon_tracingpolicy_loaded{state="skipped"} %d
`, disabled, enabled, err, load_error, partially_enabled, skipped))
	}

	reg := prometheus.NewRegistry()

	// NB(kkourt): the policy state collector uses observer.GetSensorManager() to get the sensor
	// manager because in the observer tests we only initialize metrics while the observer
	// changes for every test (see:
	// https://github.com/cilium/tetragon/blob/22eb995b19207ac0ced2dd83950ec8e8aedd122d/pkg/observer/observertesthelper/observer_test_helper.go#L272-L276)
	manager := tuo.GetTestSensorManagerWithDummyPF(t).Manager
	observer.SetSensorManager(manager)
	t.Cleanup(observer.ResetSensorManager)

	collector := NewPolicyCollector()
	reg.Register(collector)

	tp1 := tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "pizza",
		},
	}
	err := manager.AddTracingPolicy(context.TODO(), &tp1)
	require.NoError(t, err)

	// Same policy name in another domain must be distinguishable in metrics.
	tp1Grpc := grpcTracingPolicy{GenericTracingPolicy: tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "pizza",
		},
	}}
	err = manager.AddTracingPolicy(context.TODO(), &tp1Grpc)
	require.NoError(t, err)

	// Add three policies with the same name: one clusterwide, two namespaced
	tp2 := tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "amazing-one",
		},
	}
	err = manager.AddTracingPolicy(context.TODO(), &tp2)
	require.NoError(t, err)

	tp3 := tracingpolicy.GenericTracingPolicyNamespaced{
		Metadata: v1.ObjectMeta{
			Name:      "amazing-one",
			Namespace: "default",
		},
	}
	err = manager.AddTracingPolicy(context.TODO(), &tp3)
	require.NoError(t, err)

	tp4 := tracingpolicy.GenericTracingPolicyNamespaced{
		Metadata: v1.ObjectMeta{
			Name:      "amazing-one",
			Namespace: "kube-system",
		},
	}
	err = manager.AddTracingPolicy(context.TODO(), &tp4)
	require.NoError(t, err)

	// A policy gated out by its nodeSelector is counted as skipped
	tp5 := tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "salad",
		},
	}
	err = manager.AddTracingPolicyWithState(context.TODO(), &tp5, sensors.SkippedState)
	require.NoError(t, err)

	err = testutil.CollectAndCompare(collector, expectedMetrics(0, 5, 0, 0, 0, 1))
	require.NoError(t, err)

	err = manager.DisableTracingPolicy(context.TODO(), "pizza", "", tp1.TpDomain())
	require.NoError(t, err)
	err = testutil.CollectAndCompare(collector, expectedMetrics(1, 4, 0, 0, 0, 1))
	require.NoError(t, err)
}

type grpcTracingPolicy struct {
	tracingpolicy.GenericTracingPolicy
}

func (g *grpcTracingPolicy) TpDomain() string { return "grpc" }
