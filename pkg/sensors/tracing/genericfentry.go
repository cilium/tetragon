// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"errors"
	"fmt"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/idtable"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy/feats"
)

// ErrFentryEnforcement is returned for enforcement actions on fentries, which
// are not implemented yet.
var ErrFentryEnforcement = errors.New("enforcement actions (Override, Signal, Sigkill, Set, NotifyEnforcer) are not implemented for fentries yet, use kprobes instead")

type observerFentrySensor struct {
	name string
}

// sectionFentries is the section of the policy spec with the fentries, see
// RegisterPolicyHooks.
const sectionFentries = "fentries"

func init() {
	fentry := &observerFentrySensor{
		name: "fentrry sensor",
	}
	sensors.RegisterProbeType("generic_fentry", fentry)
	feats.RegisterPolicyHooks(sectionFentries, func(spec *v1alpha1.TracingPolicySpec) []feats.PolicyHook {
		return feats.HooksOf(spec.Fentries, func(fe *v1alpha1.KProbeSpec) (string, []v1alpha1.KProbeSelector) {
			return fe.Call, fe.Selectors
		})
	})
	registerKprobeHookFeatureRules(sectionFentries)
	feats.RegisterHookFeatureRule(sectionFentries, feats.HookFeatureRule{
		Desc:  "fentry",
		Feats: []bpf.FeatureProbe{bpf.FentryFeature},
	})
	// The fexit program reads the return value with bpf_get_func_ret, so
	// it fails to load without it.
	feats.RegisterHookFeatureRule(sectionFentries, feats.HookFeatureRule{
		Desc: "return probe (return: true or a returnCopy argument)",
		Match: func(spec any) bool {
			fe := spec.(*v1alpha1.KProbeSpec)
			return fe.Return || anyArg(func(arg *v1alpha1.KProbeArg) bool { return arg.ReturnCopy }, fe.Args, fe.Data)
		},
		Feats: []bpf.FeatureProbe{bpf.GetFuncRetFeature},
	})
}

func createGenericFentrySensor(
	spec *v1alpha1.TracingPolicySpec,
	name string,
	polInfo *policyInfo,
	valInfo []*kpValidateInfo,
) (*sensors.Sensor, error) {
	return createGenericKprobeSensor(spec, name, polInfo, valInfo, fentry)
}

func (k *observerFentrySensor) LoadProbe(args sensors.LoadProbeArgs) error {
	return loadGenericFentrySensor(args.BPFDir, args.Load, args.Maps, args.Verbose)
}

func loadGenericFentrySensor(bpfDir string, load *program.Program, maps []*program.Map, verbose int) error {
	if id, ok := load.LoaderData.(idtable.EntryID); ok {
		return loadSingleKprobeSensor(id, bpfDir, load, maps, verbose, true)
	}
	return fmt.Errorf("invalid loadData type: expecting idtable.EntryID and got: %T (%v)",
		load.LoaderData, load.LoaderData)
}
