// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package tracing

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/cilium/tetragon/pkg/eventhandler"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyconf"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/policystats"
	"github.com/cilium/tetragon/pkg/selectors"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

type policyInfo struct {
	name          string
	namespace     string
	domain        string
	policyID      policyfilter.PolicyID
	customHandler eventhandler.Handler

	// These maps are used to store policy-scoped information and are shared
	// between all hook types.
	policyConf     *program.Map
	policyStats    *program.Map
	selectorStats  *program.Map
	stateMap       *program.Map
	scopedStateMap *program.Map

	// stateIDs maps state names from the yaml to their IDs and scopes in eBPF.
	stateIDs map[string]selectors.StateInfo

	selectorCount int
	specOpts      *specOptions
}

func newPolicyInfo(
	policy tracingpolicy.TracingPolicy,
	policyID policyfilter.PolicyID,
) (*policyInfo, error) {
	return newPolicyInfoFromSpec(
		policy.TpDomain(),
		policy.TpNamespace(),
		policy.TpName(),
		policyID,
		policy.TpSpec(),
		eventhandler.GetCustomEventhandler(policy),
	)

}

func hasEnforcementActions(spec *v1alpha1.TracingPolicySpec) bool {
	for _, kprobe := range spec.KProbes {
		if selectors.HasEnforcementAction(kprobe.Selectors) || selectors.HasOverride(kprobe.Selectors) {
			return true
		}
	}

	for _, uprobe := range spec.UProbes {
		if selectors.HasEnforcementAction(uprobe.Selectors) || selectors.HasOverride(uprobe.Selectors) {
			return true
		}
	}

	for _, tp := range spec.Tracepoints {
		if selectors.HasEnforcementAction(tp.Selectors) || selectors.HasOverride(tp.Selectors) {
			return true
		}
	}

	for _, lsm := range spec.LsmHooks {
		if selectors.HasEnforcementAction(lsm.Selectors) || selectors.HasOverride(lsm.Selectors) {
			return true
		}
	}

	for _, usdt := range spec.Usdts {
		if selectors.HasEnforcementAction(usdt.Selectors) || selectors.HasOverride(usdt.Selectors) {
			return true
		}
	}

	return false
}

// expandMacros resolves the selectors macros referenced by every hook of the
// policy, so that everything that runs later (validation, policy mode
// classification, sensor creation) sees the final selectors. This is needed
// because a macro can be the only place that defines an enforcement action.
func expandMacros(spec *v1alpha1.TracingPolicySpec) error {
	for i := range spec.KProbes {
		if err := selectors.AppendMacrosSelectors(spec.KProbes[i].Selectors, spec.SelectorsMacros); err != nil {
			return fmt.Errorf("spec.kprobes[%d]: %w", i, err)
		}
	}

	for i := range spec.Fentries {
		if err := selectors.AppendMacrosSelectors(spec.Fentries[i].Selectors, spec.SelectorsMacros); err != nil {
			return fmt.Errorf("spec.fentries[%d]: %w", i, err)
		}
	}

	for i := range spec.UProbes {
		if err := selectors.AppendMacrosSelectors(spec.UProbes[i].Selectors, spec.SelectorsMacros); err != nil {
			return fmt.Errorf("spec.uprobes[%d]: %w", i, err)
		}
	}

	for i := range spec.Tracepoints {
		if err := selectors.AppendMacrosSelectors(spec.Tracepoints[i].Selectors, spec.SelectorsMacros); err != nil {
			return fmt.Errorf("spec.tracepoints[%d]: %w", i, err)
		}
	}

	for i := range spec.LsmHooks {
		if err := selectors.AppendMacrosSelectors(spec.LsmHooks[i].Selectors, spec.SelectorsMacros); err != nil {
			return fmt.Errorf("spec.lsmhooks[%d]: %w", i, err)
		}
	}

	for i := range spec.Usdts {
		if err := selectors.AppendMacrosSelectors(spec.Usdts[i].Selectors, spec.SelectorsMacros); err != nil {
			return fmt.Errorf("spec.usdts[%d]: %w", i, err)
		}
	}

	return nil
}

// count the total number of selectors inside a single tracing policy
func countSelectors(spec *v1alpha1.TracingPolicySpec) int {
	count := 0
	for _, kprobe := range spec.KProbes {
		count += len(kprobe.Selectors)
	}
	for _, fentry := range spec.Fentries {
		count += len(fentry.Selectors)
	}
	for _, uprobe := range spec.UProbes {
		count += len(uprobe.Selectors)
	}
	for _, tp := range spec.Tracepoints {
		count += len(tp.Selectors)
	}
	for _, lsm := range spec.LsmHooks {
		count += len(lsm.Selectors)
	}
	for _, usdt := range spec.Usdts {
		count += len(usdt.Selectors)
	}
	return count
}

func newPolicyInfoFromSpec(
	domain, namespace, name string,
	policyID policyfilter.PolicyID,
	spec *v1alpha1.TracingPolicySpec,
	customHandler eventhandler.Handler,
) (*policyInfo, error) {
	opts, err := getSpecOptions(spec.Options)
	if err != nil {
		return nil, err
	}

	stateIDs, err := indexPolicyStates(spec.States)
	if err != nil {
		return nil, err
	}

	// If enforcement is not allowed, force monitor only
	if !hasEnforcementActions(spec) {
		if opts.policyMode == policyconf.EnforceMode {
			logger.GetLogger().Warn("Policy options set mode=enforce but the policy has no enforcement actions, forcing monitor_only mode", "policy", name)
		}
		opts.policyMode = policyconf.MonitorOnlyMode
	} else if opts.policyMode == policyconf.UnsetMode {
		// if policy has enforcement actions, and there is no explicit mode set, set mode to
		// enforce, so that the same behavior before modes were introduced is maintained.
		opts.policyMode = policyconf.EnforceMode
	}

	return &policyInfo{
		name:          name,
		namespace:     namespace,
		domain:        domain,
		policyID:      policyID,
		customHandler: customHandler,
		policyConf:    nil,
		policyStats:   nil,
		selectorStats: nil,
		stateMap:      nil,
		stateIDs:      stateIDs,
		selectorCount: countSelectors(spec),
		specOpts:      opts,
	}, nil
}

func indexPolicyStates(states []v1alpha1.State) (map[string]selectors.StateInfo, error) {
	stateIDs := make(map[string]selectors.StateInfo, len(states))
	for stateID, state := range states {
		var scope uint32
		switch state.Scope {
		case "", "System":
			scope = selectors.StateScopeSystem
		case "Process":
			scope = selectors.StateScopeProcess
		case "Thread":
			scope = selectors.StateScopeThread
		default:
			return nil, fmt.Errorf("state %q has invalid scope %q: expected System, Process or Thread", state.Name, state.Scope)
		}
		if _, exists := stateIDs[state.Name]; exists {
			return nil, fmt.Errorf("duplicate state name %q", state.Name)
		}
		stateIDs[state.Name] = selectors.StateInfo{ID: uint32(stateID), Scope: scope}
	}
	return stateIDs, nil
}

func (pi *policyInfo) policyStateMaps(prog *program.Program) []*program.Map {
	if pi.stateMap != nil {
		return []*program.Map{program.MapUserFrom(pi.stateMap), program.MapUserFrom(pi.scopedStateMap)}
	}
	scopedSize := 1
	for _, state := range pi.stateIDs {
		if state.Scope != selectors.StateScopeSystem {
			scopedSize = option.Config.StateScopedMapSize
			if pi.specOpts.StateScopedMapSize != 0 {
				scopedSize = pi.specOpts.StateScopedMapSize
			}
			break
		}
	}
	pi.stateMap = program.MapBuilderPolicy("tg_state_map", prog)
	pi.stateMap.SetMaxEntries(len(pi.stateIDs))
	pi.scopedStateMap = program.MapBuilderPolicy("tg_scoped_state_map", prog)
	pi.scopedStateMap.SetMaxEntries(scopedSize)
	return []*program.Map{pi.stateMap, pi.scopedStateMap}
}

func (pi *policyInfo) selectorStatsMap(prog *program.Program) *program.Map {
	if pi.selectorStats != nil {
		return program.MapUserFrom(pi.selectorStats)
	}
	pi.selectorStats = program.MapBuilderPolicy(policystats.PolicySelectorStatsMapName, prog)
	entries := pi.selectorCount
	if entries == 0 {
		entries = 1
	}
	pi.selectorStats.SetMaxEntries(entries)
	return pi.selectorStats
}

// validateSpecActions checks every selector action against the capabilities
// declared for the hook type that will run it, so that "does this hook
// support this action?" is answered in one place.
func validateSpecActions(spec *v1alpha1.TracingPolicySpec) error {
	hasEnforcers := len(spec.Enforcers) > 0
	for i := range spec.KProbes {
		if err := kprobeActions.validate(spec.KProbes[i].Selectors, "kprobes", hasEnforcers); err != nil {
			return fmt.Errorf("error in spec.kprobes[%d]: %w", i, err)
		}
	}
	for i := range spec.Fentries {
		if err := fentryActions.validate(spec.Fentries[i].Selectors, "fentries", hasEnforcers); err != nil {
			return fmt.Errorf("error in spec.fentries[%d]: %w", i, err)
		}
	}
	for i := range spec.Tracepoints {
		if err := tracepointActions.validate(spec.Tracepoints[i].Selectors, "tracepoints", hasEnforcers); err != nil {
			return fmt.Errorf("error in spec.tracepoints[%d]: %w", i, err)
		}
	}
	for i := range spec.LsmHooks {
		if err := isValidLsmSelectors(spec.LsmHooks[i].Selectors); err != nil {
			return fmt.Errorf("error in spec.lsmHooks[%d]: %w", i, err)
		}
	}
	for i := range spec.UProbes {
		if err := uprobeActions.validate(spec.UProbes[i].Selectors, "uprobes", hasEnforcers); err != nil {
			return fmt.Errorf("error in spec.uprobes[%d]: %w", i, err)
		}
	}
	for i := range spec.Usdts {
		if err := usdtActions.validate(spec.Usdts[i].Selectors, "usdts", hasEnforcers); err != nil {
			return fmt.Errorf("error in spec.usdts[%d]: %w", i, err)
		}
	}
	return nil
}

func (pi *policyInfo) policyConfMap(prog *program.Program) *program.Map {
	if pi.policyConf != nil {
		return program.MapUserFrom(pi.policyConf)
	}
	pi.policyConf = program.MapBuilderPolicy(policyconf.PolicyConfMapName, prog)
	prog.MapLoad = append(prog.MapLoad, &program.MapLoad{
		Name: policyconf.PolicyConfMapName,
		Load: func(m *ebpf.Map, _ string) error {
			mode := policyconf.EnforceMode
			if pi.specOpts != nil {
				mode = pi.specOpts.policyMode
			}
			conf := policyconf.PolicyConf{
				Mode: mode,
			}
			key := uint32(0)
			return m.Update(key, &conf, ebpf.UpdateAny)
		},
	})
	return pi.policyConf
}

func (h policyHandler) PolicyHandler(
	policy tracingpolicy.TracingPolicy,
	policyID policyfilter.PolicyID,
) (sensors.SensorIface, error) {
	spec := policy.TpSpec()
	sections := 0
	if len(spec.KProbes) > 0 {
		sections++
	}
	if len(spec.Tracepoints) > 0 {
		sections++
	}
	if len(spec.LsmHooks) > 0 {
		sections++
	}
	if len(spec.UProbes) > 0 {
		sections++
	}
	if len(spec.Usdts) > 0 {
		sections++
	}
	if len(spec.Fentries) > 0 {
		sections++
	}
	if sections > 1 {
		return nil, errors.New("tracing policies with multiple sections of kprobes, tracepoints, lsm hooks, uprobes or usdts are currently not supported")
	}

	if err := expandMacros(spec); err != nil {
		return nil, fmt.Errorf("failed to expand selectors macros: %w", err)
	}

	if err := validateSpecActions(spec); err != nil {
		return nil, err
	}

	polInfo, err := newPolicyInfo(policy, policyID)
	if err != nil {
		return nil, fmt.Errorf("failed to parse options: %w", err)
	}

	if len(spec.KProbes) > 0 || len(spec.Fentries) > 0 {
		var kprobes []v1alpha1.KProbeSpec
		var name string

		fentry := len(spec.Fentries) > 0

		if fentry {
			name = "generic_fentry"
			kprobes = spec.Fentries
		} else {
			name = "generic_kprobe"
			kprobes = spec.KProbes
		}

		log := logger.GetLogger().With(
			"policy", tracingpolicy.TpLongname(policy),
			"sensor", name,
		)
		validateInfo, err := preValidateKprobes(log, kprobes, spec.Lists, spec.Enforcers)
		if err != nil {
			return nil, fmt.Errorf("validation failed: %w", err)
		}
		if fentry {
			return createGenericFentrySensor(spec, name, polInfo, validateInfo)
		}
		return createGenericKprobeSensor(spec, name, polInfo, validateInfo, kprobe)
	}
	if len(spec.Tracepoints) > 0 {
		validateInfo, err := preValidateTracepoints(spec.Tracepoints, spec.Enforcers)
		if err != nil {
			return nil, fmt.Errorf("tracepoint validation failed: %w", err)
		}
		return createGenericTracepointSensor(spec, "generic_tracepoint", polInfo, validateInfo)
	}
	if len(spec.LsmHooks) > 0 {
		if err := preValidateLsmHooks(spec.LsmHooks); err != nil {
			return nil, fmt.Errorf("lsm validation failed: %w", err)
		}
		return createGenericLsmSensor(spec, "generic_lsm", polInfo)
	}
	if len(spec.UProbes) > 0 {
		return createGenericUprobeSensor(spec, "generic_uprobe", polInfo)
	}
	if len(spec.Usdts) > 0 {
		return createGenericUsdtSensor(spec, "generic_usdt", polInfo)
	}
	return nil, nil
}
