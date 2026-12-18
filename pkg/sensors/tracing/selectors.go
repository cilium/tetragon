// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf"

	"github.com/cilium/tetragon/pkg/api/processapi"
	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/kernels"
	"github.com/cilium/tetragon/pkg/mbset"
	"github.com/cilium/tetragon/pkg/selectors"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
)

func validateSubStringSelectorFeatures(selectorSpecs []v1alpha1.KProbeSelector) error {
	if selectors.HasOperator(selectorSpecs, selectors.SelectorOpSubString) && !bpf.HasKfunc("bpf_strnstr") {
		return errors.New("can't use SubString operator, no kernel support")
	}
	if selectors.HasOperator(selectorSpecs, selectors.SelectorOpSubStringIgnCase) && !bpf.HasKfunc("bpf_strncasestr") {
		return errors.New("can't use SubStringIgnCase operator, no kernel support")
	}
	return nil
}

// validateSignalActions rejects Sigkill and Signal actions when large BPF
// programs are not enabled. The small BPF programs don't send signals at all,
// so these actions would silently do nothing.
func validateSignalActions(selectorSpecs []v1alpha1.KProbeSelector) error {
	if selectors.HasSignalAction(selectorSpecs) && !config.EnableLargeProgs() {
		return errors.New("sigkill and signal actions require large progs support")
	}
	return nil
}

// validateReturnArgsActions rejects a hook that combines matchActions with
// matchReturnArgs, in the same or in different selectors. matchActions run at
// function entry, before the return value is known, so matchReturnArgs can't
// gate them, and whether a selector with matchReturnArgs is the first match is
// only known when the function returns.
func validateReturnArgsActions(selectorSpecs []v1alpha1.KProbeSelector) error {
	actionsIdx, retArgsIdx := -1, -1
	for i := range selectorSpecs {
		if actionsIdx < 0 && len(selectorSpecs[i].MatchActions) > 0 {
			actionsIdx = i
		}
		if retArgsIdx < 0 && len(selectorSpecs[i].MatchReturnArgs) > 0 {
			retArgsIdx = i
		}
	}
	if actionsIdx >= 0 && retArgsIdx >= 0 {
		return fmt.Errorf("selectors[%d]: matchActions can't be combined with matchReturnArgs in the same hook (selectors[%d] has matchReturnArgs) because they run before the return value is known, use matchReturnActions instead", actionsIdx, retArgsIdx)
	}
	return nil
}

// firstReturnSelector returns the index and field name of the first selector
// using matchReturnArgs or matchReturnActions, or -1 if none does.
func firstReturnSelector(selectorSpecs []v1alpha1.KProbeSelector) (int, string) {
	for i := range selectorSpecs {
		if len(selectorSpecs[i].MatchReturnArgs) > 0 {
			return i, "matchReturnArgs"
		}
		if len(selectorSpecs[i].MatchReturnActions) > 0 {
			return i, "matchReturnActions"
		}
	}
	return -1, ""
}

// validateReturnSelectors rejects matchReturnArgs and matchReturnActions on a
// hook without a return probe, where they would never be evaluated.
func validateReturnSelectors(selectorSpecs []v1alpha1.KProbeSelector, hasReturn bool) error {
	if hasReturn {
		return nil
	}
	if i, field := firstReturnSelector(selectorSpecs); i >= 0 {
		return fmt.Errorf("selectors[%d]: %s requires return: true", i, field)
	}
	return nil
}

// ErrNoReturnProbe is returned for matchReturnArgs or matchReturnActions on a
// hook type that never has a return probe.
var ErrNoReturnProbe = errors.New("hook type has no return probe")

// validateNoReturnSelectors rejects matchReturnArgs and matchReturnActions on
// hook types that never have a return probe, where they would be silently
// ignored.
func validateNoReturnSelectors(selectorSpecs []v1alpha1.KProbeSelector, hookType string) error {
	if i, field := firstReturnSelector(selectorSpecs); i >= 0 {
		return fmt.Errorf("selectors[%d]: %s is not supported for %s: %w", i, field, hookType, ErrNoReturnProbe)
	}
	return nil
}

// ErrReturnOverride is returned for an Override in matchReturnActions of a
// kprobe or fentry.
var ErrReturnOverride = errors.New("action Override is not supported in matchReturnActions for kprobes and fentries, use matchActions instead")

// hookActions declares which selector actions a hook type supports, so that
// "does this hook support this action?" is answered in one place instead of
// ad hoc in each sensor. The GENERIC_* compile-time gates in
// bpf/process/generic_calls.h are the ground truth; keep the declarations in
// sync when an action is ported to a new hook type.
type hookActions struct {
	// enforcer is true when the hook implements the enforcer actions
	// (NotifyEnforcer, CleanupEnforcerNotification), which BPF only compiles
	// for kprobes and tracepoints.
	enforcer bool
	// url is true when the hook implements the GetUrl and DnsLookup actions.
	url bool
	// allowed, when non-nil, is the complete list of actions the hook
	// implements in matchActions; anything else is rejected.
	allowed []string
	// noEnforcement is true when the hook implements no enforcement action
	// (fentries).
	noEnforcement bool
}

var (
	kprobeActions     = hookActions{enforcer: true, url: true}
	fentryActions     = hookActions{url: true, noEnforcement: true}
	tracepointActions = hookActions{enforcer: true, url: true}
	lsmActions        = hookActions{allowed: []string{"post", "sigkill", "signal", "nopost", "override", "updatestate"}}
	uprobeActions     = hookActions{}
	usdtActions       = hookActions{}
)

// validate checks every selector action against the hook's declared
// capabilities. hasEnforcers reports whether the spec defines enforcers.
func (h hookActions) validate(selList []v1alpha1.KProbeSelector, hookType string, hasEnforcers bool) error {
	if h.noEnforcement && selectors.HasEnforcementAction(selList) {
		return ErrFentryEnforcement
	}
	for i := range selList {
		for j := range selList[i].MatchActions {
			a := &selList[i].MatchActions[j]
			if h.allowed != nil && !slices.Contains(h.allowed, strings.ToLower(a.Action)) {
				return fmt.Errorf("%s action is not supported for %s", a.Action, hookType)
			}
			act := selectors.ActionTypeFromString(a.Action)
			if err := h.checkAction(act, hookType); err != nil {
				return err
			}
			if act == selectors.ActionTypeNotifyEnforcer && h.enforcer && !hasEnforcers {
				return errors.New("NotifyEnforcer action specified, but spec contains no enforcers")
			}
		}
		for j := range selList[i].MatchReturnActions {
			if err := h.checkAction(selectors.ActionTypeFromString(selList[i].MatchReturnActions[j].Action), hookType); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkAction rejects an action class the hook does not implement. Actions
// not recognized here are left to the remaining selector validation.
func (h hookActions) checkAction(act int32, hookType string) error {
	switch act {
	case selectors.ActionTypeNotifyEnforcer, selectors.ActionTypeCleanupEnforcerNotification:
		if !h.enforcer {
			return fmt.Errorf("enforcer actions are not supported for %s", hookType)
		}
	case selectors.ActionTypeGetUrl, selectors.ActionTypeDnsLookup:
		if !h.url {
			return fmt.Errorf("GetUrl and DnsLookup actions not supported for %s", hookType)
		}
	}
	return nil
}

// validateKprobeReturnOverride rejects Override in matchReturnActions for
// kprobes and fentries. The return probe (kretprobe or fexit) runs after the
// function has already returned, so it can't override the function.
func validateKprobeReturnOverride(selectorSpecs []v1alpha1.KProbeSelector) error {
	for i := range selectorSpecs {
		for j, action := range selectorSpecs[i].MatchReturnActions {
			if selectors.ActionTypeFromString(action.Action) == selectors.ActionTypeOverride {
				return fmt.Errorf("selectors[%d].matchReturnActions[%d]: %w", i, j, ErrReturnOverride)
			}
		}
	}
	return nil
}

func selectorsMaploads(load *program.Program, ks *selectors.KernelSelectorState, index uint32, funcID int) []*program.MapLoad {
	rewriteSelectorConstants(load, ks.Usage())
	selBuff := ks.CopyToFixedBuffer()
	maps := []*program.MapLoad{
		{
			Name: "filter_map",
			Load: func(m *ebpf.Map, _ string) error {
				return m.Update(index, selBuff[:], ebpf.UpdateAny)
			},
		}, {
			Name: "argfilter_maps",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateArgFilterMaps(ks, pinPathPrefix, outerMap)
			},
		}, {
			Name: "addr4lpm_maps",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateAddr4FilterMaps(ks, pinPathPrefix, outerMap)
			},
		}, {
			Name: "addr6lpm_maps",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateAddr6FilterMaps(ks, pinPathPrefix, outerMap)
			},
		}, {
			Name: "tg_mb_sel_opts",
			Load: func(outerMap *ebpf.Map, _ string) error {
				return populateMatchBinariesMaps(ks, outerMap, funcID)
			},
		}, {
			Name: "tg_mb_paths",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateMatchBinariesPathsMaps(ks, pinPathPrefix, outerMap, funcID)
			},
		}, {
			Name: "string_prefix_maps",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringPrefixFilterMaps(ks, pinPathPrefix, outerMap)
			},
		}, {
			Name: "string_postfix_maps",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringPostfixFilterMaps(ks, pinPathPrefix, outerMap)
			},
		}, {
			Name: "string_maps_0",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 0)
			},
		}, {
			Name: "string_maps_1",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 1)
			},
		}, {
			Name: "string_maps_2",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 2)
			},
		}, {
			Name: "string_maps_3",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 3)
			},
		}, {
			Name: "string_maps_4",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 4)
			},
		}, {
			Name: "string_maps_5",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 5)
			},
		}, {
			Name: "string_maps_6",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 6)
			},
		}, {
			Name: "string_maps_7",
			Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
				return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 7)
			},
		}, {
			Name: "substring_map",
			Load: func(outerMap *ebpf.Map, _ string) error {
				return populateSubStringMap(outerMap, ks)
			},
		},
	}
	if len(ks.MatchWorkloadIDs()) > 0 {
		maps = append(maps, &program.MapLoad{
			Name: "workloads_map",
			Load: func(m *ebpf.Map, _ string) error {
				for selID, polID := range ks.MatchWorkloadIDs() {
					if err := m.Update(uint32(selID), polID, ebpf.UpdateAny); err != nil {
						return err
					}
				}
				return nil
			},
		})
	}
	if kernels.MinKernelVersion("5.11") {
		maps = append(maps, []*program.MapLoad{
			{
				Name: "string_maps_8",
				Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
					return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 8)
				},
			}, {
				Name: "string_maps_9",
				Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
					return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 9)
				},
			}, {
				Name: "string_maps_10",
				Load: func(outerMap *ebpf.Map, pinPathPrefix string) error {
					return populateStringFilterMaps(ks, pinPathPrefix, outerMap, 10)
				},
			},
		}...)
	}
	return maps
}

func populateSubStringMap(m *ebpf.Map, k *selectors.KernelSelectorState) error {
	for idx, ss := range k.SubStrings() {
		dst := make([]byte, 100)
		copy(dst, ss[:])

		if err := m.Update(uint32(idx), dst, ebpf.UpdateAny); err != nil {
			return err
		}
	}
	return nil
}

// matchBinariesMaxEntries returns the max entries of the tg_mb_sel_opts and tg_mb_paths maps
// of a program, given the selector states of all the probes it serves. The maps can be shared by
// multiple probes (e.g., multi kprobes), each one using its own keys (see
// KernelSelectorState.ProbeSelectorID()), so they need to fit the entries of all of them.
func matchBinariesMaxEntries(states ...*selectors.KernelSelectorState) int {
	entries := 0
	for _, state := range states {
		if state != nil {
			entries += len(state.MatchBinaries())
		}
	}
	// BPF maps cannot have 0 max entries
	return max(entries, 1)
}

// createSelectorMaps creates the selector maps. mbEntries is the max entries of the
// tg_mb_sel_opts and tg_mb_paths maps (see matchBinariesMaxEntries()).
func createSelectorMaps(load *program.Program, state *selectors.KernelSelectorState, substringMapEntries int, mbEntries int) []*program.Map {
	var maps []*program.Map
	if substringMapEntries > 0 {
		substringMap := program.MapBuilderProgram("substring_map", load)
		substringMap.SetMaxEntries(substringMapEntries)
		maps = append(maps, substringMap)
	}

	argFilterMaps := program.MapBuilderProgram("argfilter_maps", load)
	if state != nil && !kernels.MinKernelVersion("5.9") {
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		maxEntries := state.ValueMapsMaxEntries()
		argFilterMaps.SetInnerMaxEntries(maxEntries)
	}
	maps = append(maps, argFilterMaps)

	addr4FilterMaps := program.MapBuilderProgram("addr4lpm_maps", load)
	if state != nil && !kernels.MinKernelVersion("5.9") {
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		maxEntries := state.Addr4MapsMaxEntries()
		addr4FilterMaps.SetInnerMaxEntries(maxEntries)
	}
	maps = append(maps, addr4FilterMaps)

	addr6FilterMaps := program.MapBuilderProgram("addr6lpm_maps", load)
	if state != nil && !kernels.MinKernelVersion("5.9") {
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		maxEntries := state.Addr6MapsMaxEntries()
		addr6FilterMaps.SetInnerMaxEntries(maxEntries)
	}
	maps = append(maps, addr6FilterMaps)

	var stringFilterMap [selectors.StringMapsNumSubMaps]*program.Map
	numSubMaps := selectors.StringMapsNumSubMaps
	if !kernels.MinKernelVersion("5.11") {
		numSubMaps = selectors.StringMapsNumSubMapsSmall
	}

	for stringMapIndex := range numSubMaps {
		stringFilterMap[stringMapIndex] = program.MapBuilderProgram(fmt.Sprintf("string_maps_%d", stringMapIndex), load)
		if state != nil && !kernels.MinKernelVersion("5.9") {
			// Versions before 5.9 do not allow inner maps to have different sizes.
			// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
			maxEntries := state.StringMapsMaxEntries(stringMapIndex)
			stringFilterMap[stringMapIndex].SetInnerMaxEntries(maxEntries)
		}
		maps = append(maps, stringFilterMap[stringMapIndex])
	}

	stringPrefixFilterMaps := program.MapBuilderProgram("string_prefix_maps", load)
	if state != nil && !kernels.MinKernelVersion("5.9") {
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		maxEntries := state.StringPrefixMapsMaxEntries()
		stringPrefixFilterMaps.SetInnerMaxEntries(maxEntries)
	}
	maps = append(maps, stringPrefixFilterMaps)

	stringPostfixFilterMaps := program.MapBuilderProgram("string_postfix_maps", load)
	if state != nil && !kernels.MinKernelVersion("5.9") {
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		maxEntries := state.StringPostfixMapsMaxEntries()
		stringPostfixFilterMaps.SetInnerMaxEntries(maxEntries)
	}
	maps = append(maps, stringPostfixFilterMaps)

	matchBinariesPaths := program.MapBuilderProgram("tg_mb_paths", load)
	if state != nil && !kernels.MinKernelVersion("5.9") {
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		maxEntries := state.MatchBinariesPathsMaxEntries()
		matchBinariesPaths.SetInnerMaxEntries(maxEntries)
	}
	matchBinariesPaths.SetMaxEntries(mbEntries)
	maps = append(maps, matchBinariesPaths)

	selMatchBinariesMap := program.MapBuilderProgram("tg_mb_sel_opts", load)
	selMatchBinariesMap.SetMaxEntries(mbEntries)
	maps = append(maps, selMatchBinariesMap)

	return maps
}

func populateArgFilterMaps(
	k *selectors.KernelSelectorState,
	pinPathPrefix string,
	outerMap *ebpf.Map,
) error {
	maxEntries := k.ValueMapsMaxEntries()
	for i, vm := range k.ValueMaps() {
		nrEntries := uint32(len(vm.Data))
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		if !kernels.MinKernelVersion("5.9") {
			nrEntries = uint32(maxEntries)
		}
		err := populateArgFilterMap(pinPathPrefix, outerMap, uint32(i), vm.Data, nrEntries)
		if err != nil {
			return err
		}
	}
	return nil
}

func populateArgFilterMap(
	pinPathPrefix string,
	outerMap *ebpf.Map,
	innerID uint32,
	innerData map[[8]byte]struct{},
	maxEntries uint32,
) error {
	innerName := fmt.Sprintf("argfilter_map_%d", innerID)
	innerSpec := &ebpf.MapSpec{
		Name:       innerName,
		Type:       ebpf.Hash,
		KeySize:    8, // NB: hardcoded to 64 bits for now
		ValueSize:  uint32(1),
		MaxEntries: maxEntries,
	}
	innerMap, err := ebpf.NewMapWithOptions(innerSpec, ebpf.MapOptions{
		PinPath: sensors.PathJoin(pinPathPrefix, innerName),
	})
	if err != nil {
		return fmt.Errorf("creating innerMap %s failed: %w", innerName, err)
	}
	defer innerMap.Close()

	one := uint8(1)
	for val := range innerData {
		err := innerMap.Update(val[:], one, 0)
		if err != nil {
			return fmt.Errorf("failed to insert value into %s: %w", innerName, err)
		}
	}

	if err := outerMap.Update(uint32(innerID), uint32(innerMap.FD()), 0); err != nil {
		return fmt.Errorf("failed to insert %s: %w", innerName, err)
	}

	return nil
}

func populateAddr4FilterMaps(
	k *selectors.KernelSelectorState,
	pinPathPrefix string,
	outerMap *ebpf.Map,
) error {
	maxEntries := k.Addr4MapsMaxEntries()
	for i, am := range k.Addr4Maps() {
		nrEntries := uint32(len(am))
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		if !kernels.MinKernelVersion("5.9") {
			nrEntries = uint32(maxEntries)
		}
		err := populateAddr4FilterMap(pinPathPrefix, outerMap, uint32(i), am, nrEntries)
		if err != nil {
			return err
		}
	}
	return nil
}

func populateAddr4FilterMap(
	pinPathPrefix string,
	outerMap *ebpf.Map,
	innerID uint32,
	innerData map[selectors.KernelLPMTrie4]struct{},
	maxEntries uint32,
) error {
	innerName := fmt.Sprintf("addr4filter_map_%d", innerID)
	innerSpec := &ebpf.MapSpec{
		Name:       innerName,
		Type:       ebpf.LPMTrie,
		KeySize:    8, // NB: KernelLpmTrie4 consists of 32bit prefix and 32bit address
		ValueSize:  uint32(1),
		MaxEntries: maxEntries,
		Flags:      bpf.BPF_F_NO_PREALLOC,
	}
	innerMap, err := ebpf.NewMapWithOptions(innerSpec, ebpf.MapOptions{
		PinPath: sensors.PathJoin(pinPathPrefix, innerName),
	})
	if err != nil {
		return fmt.Errorf("creating innerMap %s failed: %w", innerName, err)
	}
	defer innerMap.Close()

	one := uint8(1)
	for val := range innerData {
		err := innerMap.Update(val, one, 0)
		if err != nil {
			return fmt.Errorf("failed to insert value into %s: %w", innerName, err)
		}
	}

	if err := outerMap.Update(uint32(innerID), uint32(innerMap.FD()), 0); err != nil {
		return fmt.Errorf("failed to insert %s: %w", innerName, err)
	}

	return nil
}

func populateAddr6FilterMaps(
	k *selectors.KernelSelectorState,
	pinPathPrefix string,
	outerMap *ebpf.Map,
) error {
	maxEntries := k.Addr6MapsMaxEntries()
	for i, am := range k.Addr6Maps() {
		nrEntries := uint32(len(am))
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		if !kernels.MinKernelVersion("5.9") {
			nrEntries = uint32(maxEntries)
		}
		err := populateAddr6FilterMap(pinPathPrefix, outerMap, uint32(i), am, nrEntries)
		if err != nil {
			return err
		}
	}
	return nil
}

func populateAddr6FilterMap(
	pinPathPrefix string,
	outerMap *ebpf.Map,
	innerID uint32,
	innerData map[selectors.KernelLPMTrie6]struct{},
	maxEntries uint32,
) error {
	innerName := fmt.Sprintf("addr6filter_map_%d", innerID)
	innerSpec := &ebpf.MapSpec{
		Name:       innerName,
		Type:       ebpf.LPMTrie,
		KeySize:    20, // NB: KernelLpmTrie6 consists of 32bit prefix and 128bit address
		ValueSize:  uint32(1),
		MaxEntries: maxEntries,
		Flags:      bpf.BPF_F_NO_PREALLOC,
	}
	innerMap, err := ebpf.NewMapWithOptions(innerSpec, ebpf.MapOptions{
		PinPath: sensors.PathJoin(pinPathPrefix, innerName),
	})
	if err != nil {
		return fmt.Errorf("creating innerMap %s failed: %w", innerName, err)
	}
	defer innerMap.Close()

	one := uint8(1)
	for val := range innerData {
		err := innerMap.Update(val, one, 0)
		if err != nil {
			return fmt.Errorf("failed to insert value into %s: %w", innerName, err)
		}
	}

	if err := outerMap.Update(uint32(innerID), uint32(innerMap.FD()), 0); err != nil {
		return fmt.Errorf("failed to insert %s: %w", innerName, err)
	}

	return nil
}

func populateStringFilterMaps(
	k *selectors.KernelSelectorState,
	pinPathPrefix string,
	outerMap *ebpf.Map,
	subMap int,
) error {
	maxEntries := k.StringMapsMaxEntries(subMap)
	for i, am := range k.StringMaps(subMap) {
		nrEntries := uint32(len(am))
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		if !kernels.MinKernelVersion("5.9") {
			nrEntries = uint32(maxEntries)
		}
		err := populateStringFilterMap(pinPathPrefix, outerMap, subMap, uint32(i), am, nrEntries)
		if err != nil {
			return err
		}
	}
	return nil
}

func populateStringFilterMap(
	pinPathPrefix string,
	outerMap *ebpf.Map,
	subMap int,
	innerID uint32,
	innerData map[[selectors.MaxStringMapsSize]byte]struct{},
	maxEntries uint32,
) error {
	mapKeySize := selectors.StringMapsSizes[subMap]
	if subMap == 7 && !kernels.MinKernelVersion("5.11") {
		mapKeySize = selectors.StringMapSize7a
	}
	innerName := fmt.Sprintf("string_maps_%d_%d", subMap, innerID)
	innerSpec := &ebpf.MapSpec{
		Name:       innerName,
		Type:       ebpf.Hash,
		KeySize:    uint32(mapKeySize),
		ValueSize:  uint32(1),
		MaxEntries: maxEntries,
	}
	innerMap, err := ebpf.NewMapWithOptions(innerSpec, ebpf.MapOptions{
		PinPath: sensors.PathJoin(pinPathPrefix, innerName),
	})
	if err != nil {
		return fmt.Errorf("creating innerMap %s failed: %w", innerName, err)
	}
	defer innerMap.Close()

	one := uint8(1)
	for rawVal := range innerData {
		val := rawVal[:mapKeySize]
		err := innerMap.Update(val, one, 0)
		if err != nil {
			return fmt.Errorf("failed to insert value into %s: %w", innerName, err)
		}
	}

	if err := outerMap.Update(uint32(innerID), uint32(innerMap.FD()), 0); err != nil {
		return fmt.Errorf("failed to insert %s: %w", innerName, err)
	}

	return nil
}

func funcSelectorID(funcID, selID int) uint32 {
	return uint32(funcID<<16 + selID)
}

func populateMatchBinariesMaps(
	ks *selectors.KernelSelectorState,
	bpfMap *ebpf.Map,
	funcID int,
) error {
	for selID, sel := range ks.MatchBinaries() {
		if err := bpfMap.Update(funcSelectorID(funcID, selID), sel, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("failed to insert %v: %w", sel, err)
		}
	}
	return nil
}

func populateMatchBinariesPathsMaps(
	k *selectors.KernelSelectorState,
	pinPathPrefix string,
	outerMap *ebpf.Map,
	funcID int,
) error {
	maxEntriesFromAllSelector := k.MatchBinariesPathsMaxEntries()
	matchBinaries := k.MatchBinaries()
	for selectorID, paths := range k.MatchBinariesPaths() {
		maxEntries := len(paths)
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		if !kernels.MinKernelVersion("5.9") {
			maxEntries = maxEntriesFromAllSelector
		}

		innerName := fmt.Sprintf("tg_mb_path_%d", funcSelectorID(funcID, selectorID))
		innerSpec := &ebpf.MapSpec{
			Name:       innerName,
			Type:       ebpf.Hash,
			KeySize:    uint32(processapi.BINARY_PATH_MAX_LEN),
			ValueSize:  uint32(1),
			MaxEntries: uint32(maxEntries),
		}
		innerMap, err := ebpf.NewMapWithOptions(innerSpec, ebpf.MapOptions{
			PinPath: sensors.PathJoin(pinPathPrefix, innerName),
		})
		if err != nil {
			return fmt.Errorf("creating innerMap %s failed: %w", innerName, err)
		}
		defer innerMap.Close()

		for _, path := range paths {
			err := innerMap.Update(path, uint8(1), 0)
			if err != nil {
				return fmt.Errorf("failed to insert value into %s: %w", innerName, err)
			}
		}

		if err := outerMap.Update(funcSelectorID(funcID, selectorID), uint32(innerMap.FD()), 0); err != nil {
			return fmt.Errorf("failed to insert %s: %w", innerName, err)
		}

		mbSelector := matchBinaries[selectorID]
		if mbSelector.MBSetID != mbset.InvalidID {
			if err := mbset.UpdateMap(mbSelector.MBSetID, paths); err != nil {
				return fmt.Errorf("updating mbset map failed: %w", err)
			}
		}
	}
	return nil
}

func populateStringPrefixFilterMaps(
	k *selectors.KernelSelectorState,
	pinPathPrefix string,
	outerMap *ebpf.Map,
) error {
	maxEntries := k.StringPrefixMapsMaxEntries()
	for i, am := range k.StringPrefixMaps() {
		nrEntries := uint32(len(am))
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		if !kernels.MinKernelVersion("5.9") {
			nrEntries = uint32(maxEntries)
		}
		err := populateStringPrefixFilterMap(pinPathPrefix, outerMap, uint32(i), am, nrEntries)
		if err != nil {
			return err
		}
	}
	return nil
}

func populateStringPrefixFilterMap(
	pinPathPrefix string,
	outerMap *ebpf.Map,
	innerID uint32,
	innerData map[selectors.KernelLPMTrieStringPrefix]struct{},
	maxEntries uint32,
) error {
	innerName := fmt.Sprintf("string_prefix_map_%d", innerID)
	innerSpec := &ebpf.MapSpec{
		Name:       innerName,
		Type:       ebpf.LPMTrie,
		KeySize:    4 + selectors.StringPrefixMaxLength, // NB: KernelLpmTrieStringPrefix consists of 32bit prefix and 256 byte data
		ValueSize:  uint32(1),
		MaxEntries: maxEntries,
		Flags:      bpf.BPF_F_NO_PREALLOC,
	}
	innerMap, err := ebpf.NewMapWithOptions(innerSpec, ebpf.MapOptions{
		PinPath: sensors.PathJoin(pinPathPrefix, innerName),
	})
	if err != nil {
		return fmt.Errorf("creating innerMap %s failed: %w", innerName, err)
	}
	defer innerMap.Close()

	one := uint8(1)
	for val := range innerData {
		err := innerMap.Update(val, one, 0)
		if err != nil {
			return fmt.Errorf("failed to insert value into %s: %w", innerName, err)
		}
	}

	if err := outerMap.Update(uint32(innerID), uint32(innerMap.FD()), 0); err != nil {
		return fmt.Errorf("failed to insert %s: %w", innerName, err)
	}

	return nil
}

func populateStringPostfixFilterMaps(
	k *selectors.KernelSelectorState,
	pinPathPrefix string,
	outerMap *ebpf.Map,
) error {
	maxEntries := k.StringPostfixMapsMaxEntries()
	for i, am := range k.StringPostfixMaps() {
		nrEntries := uint32(len(am))
		// Versions before 5.9 do not allow inner maps to have different sizes.
		// See: https://lore.kernel.org/bpf/20200828011800.1970018-1-kafai@fb.com/
		if !kernels.MinKernelVersion("5.9") {
			nrEntries = uint32(maxEntries)
		}
		err := populateStringPostfixFilterMap(pinPathPrefix, outerMap, uint32(i), am, nrEntries)
		if err != nil {
			return err
		}
	}
	return nil
}

func populateStringPostfixFilterMap(
	pinPathPrefix string,
	outerMap *ebpf.Map,
	innerID uint32,
	innerData map[selectors.KernelLPMTrieStringPostfix]struct{},
	maxEntries uint32,
) error {
	innerName := fmt.Sprintf("string_postfix_map_%d", innerID)
	innerSpec := &ebpf.MapSpec{
		Name:       innerName,
		Type:       ebpf.LPMTrie,
		KeySize:    4 + selectors.StringPostfixMaxLength, // NB: KernelLpmTrieStringPostfix consists of 32bit prefix and 128 byte data
		ValueSize:  uint32(1),
		MaxEntries: maxEntries,
		Flags:      bpf.BPF_F_NO_PREALLOC,
	}
	innerMap, err := ebpf.NewMapWithOptions(innerSpec, ebpf.MapOptions{
		PinPath: sensors.PathJoin(pinPathPrefix, innerName),
	})
	if err != nil {
		return fmt.Errorf("creating innerMap %s failed: %w", innerName, err)
	}
	defer innerMap.Close()

	one := uint8(1)
	for val := range innerData {
		err := innerMap.Update(val, one, 0)
		if err != nil {
			return fmt.Errorf("failed to insert value into %s: %w", innerName, err)
		}
	}

	if err := outerMap.Update(uint32(innerID), uint32(innerMap.FD()), 0); err != nil {
		return fmt.Errorf("failed to insert %s: %w", innerName, err)
	}

	return nil
}
