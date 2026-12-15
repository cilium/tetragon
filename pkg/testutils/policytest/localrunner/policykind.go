// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package localrunner

import (
	"context"
	"errors"
	"fmt"

	grpc "google.golang.org/grpc"
	"sigs.k8s.io/yaml"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/testutils/policytest"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

// PolicyKind loads and unloads the policies of one kind field. Other packages
// add kinds with RegisterPolicyKind.
type PolicyKind struct {
	// Prepare parses a policy and returns its name and the policy to load. A
	// non-empty podSelector scopes the policy to the pods with these labels.
	Prepare func(pol policytest.Policy, podSelector map[string]string) (string, policytest.Policy, error)
	Load    func(ctx context.Context, conn grpc.ClientConnInterface, pol policytest.Policy) error
	// UnloadFailed is set if the agent keeps a policy that failed to load.
	UnloadFailed bool
	Unload       func(ctx context.Context, conn grpc.ClientConnInterface, name string) error
	// SetMonitorMode puts a policy in monitor mode. Without it, tests run in
	// monitor mode skip.
	SetMonitorMode func(ctx context.Context, conn grpc.ClientConnInterface, name string) error
	// ActionCounts returns the action counters of a policy. Without it,
	// scenarios that check action counts fail.
	ActionCounts func(ctx context.Context, conn grpc.ClientConnInterface, name string) (*tetragon.TracingPolicyActionCounters, error)
}

var policyKinds = map[string]*PolicyKind{
	v1alpha1.TPKindDefinition:           tracingPolicyKind,
	v1alpha1.TPNamespacedKindDefinition: tracingPolicyKind,
}

// RegisterPolicyKind adds the PolicyKind of the policies whose kind field is
// kind. Call it from an init function.
func RegisterPolicyKind(kind string, k *PolicyKind) {
	if _, ok := policyKinds[kind]; ok {
		panic(fmt.Sprintf("policy kind %q registered twice", kind))
	}
	policyKinds[kind] = k
}

// policyKindOf returns the kind field of a policy and its PolicyKind.
func policyKindOf(pol policytest.Policy) (string, *PolicyKind, error) {
	var meta tracingpolicy.TypeMeta
	if err := yaml.Unmarshal([]byte(pol), &meta); err != nil {
		return "", nil, fmt.Errorf("failed to read the policy kind: %w", err)
	}
	k, ok := policyKinds[meta.Kind]
	if !ok {
		return "", nil, fmt.Errorf("unknown policy kind %q", meta.Kind)
	}
	return meta.Kind, k, nil
}

var errNoMonitorMode = errors.New("policy kind has no monitor mode")

// TODO: change this when we add support for namespaced policies
const tracingPolicyNamespace = ""

var tracingPolicyKind = &PolicyKind{
	Prepare: func(pol policytest.Policy, podSelector map[string]string) (string, policytest.Policy, error) {
		tp, err := tracingpolicy.FromYAML(string(pol))
		if err != nil {
			return "", "", fmt.Errorf("failed to parse policy: %w", err)
		}
		if len(podSelector) > 0 {
			pol, err = injectPodSelector(tp, podSelector)
			if err != nil {
				return "", "", fmt.Errorf("failed to inject podSelector: %w", err)
			}
		}
		return tp.TpName(), pol, nil
	},
	Load: func(ctx context.Context, conn grpc.ClientConnInterface, pol policytest.Policy) error {
		_, err := tetragon.NewFineGuidanceSensorsClient(conn).AddTracingPolicy(ctx, &tetragon.AddTracingPolicyRequest{
			Yaml: string(pol),
		})
		return err
	},
	// the agent keeps a policy that failed to load
	UnloadFailed: true,
	Unload: func(ctx context.Context, conn grpc.ClientConnInterface, name string) error {
		_, err := tetragon.NewFineGuidanceSensorsClient(conn).DeleteTracingPolicy(ctx, &tetragon.DeleteTracingPolicyRequest{
			Name:      name,
			Namespace: tracingPolicyNamespace,
		})
		return err
	},
	SetMonitorMode: func(ctx context.Context, conn grpc.ClientConnInterface, name string) error {
		_, err := tetragon.NewFineGuidanceSensorsClient(conn).ConfigureTracingPolicy(ctx, &tetragon.ConfigureTracingPolicyRequest{
			Name:      name,
			Namespace: tracingPolicyNamespace,
			Mode:      new(tetragon.TracingPolicyMode_TP_MODE_MONITOR),
		})
		return err
	},
	ActionCounts: func(ctx context.Context, conn grpc.ClientConnInterface, name string) (*tetragon.TracingPolicyActionCounters, error) {
		res, err := tetragon.NewFineGuidanceSensorsClient(conn).ListTracingPolicies(ctx, &tetragon.ListTracingPoliciesRequest{})
		if err != nil {
			return nil, err
		}
		for _, pol := range res.GetPolicies() {
			if pol.Name == name && pol.Namespace == tracingPolicyNamespace {
				return pol.GetStats().GetActionCounters(), nil
			}
		}
		return nil, errors.New("policy not found")
	},
}
