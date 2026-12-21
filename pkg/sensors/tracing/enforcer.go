// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"

	"github.com/cilium/tetragon/pkg/arch"
	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/metrics/enforcermetrics"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
	"github.com/cilium/tetragon/pkg/tracingpolicy/feats"
)

type enforcerHandler struct {
	syscallsSyms []string
}

type enforcerPolicy struct {
	mu        sync.Mutex
	enforcers map[string]*enforcerHandler
}

func newEnforcerPolicy() *enforcerPolicy {
	return &enforcerPolicy{
		enforcers: map[string]*enforcerHandler{},
	}
}

var (
	// global enforcer policy
	gEnforcerPolicy = newEnforcerPolicy()
)

// sectionEnforcers is the section of the policy spec with the enforcers, see
// RegisterPolicyHooks.
const sectionEnforcers = "enforcers"

// enforcerHook is the spec of the enforcer hooks passed to their feature
// rules, which also depend on the lists and the options of the policy.
type enforcerHook struct {
	hasSyscall     bool
	hasSecurity    bool
	overrideMethod OverrideMethod
}

// usesFmodRet returns true if the enforcer uses fmod_ret, see
// createEnforcerSensor: security_ functions can't use override return.
func (h *enforcerHook) usesFmodRet() bool {
	return h.hasSecurity || h.overrideMethod == OverrideMethodFmodRet
}

func init() {
	sensors.RegisterProbeType("enforcer", gEnforcerPolicy)
	sensors.RegisterPolicyHandlerAtInit("enforcer", gEnforcerPolicy)

	feats.RegisterPolicyHooks(sectionEnforcers, func(spec *v1alpha1.TracingPolicySpec) []feats.PolicyHook {
		// invalid options are reported by the enforcer policy handler
		overrideMethod := OverrideMethodDefault
		if opts, err := getSpecOptions(spec.Options); err == nil {
			overrideMethod = opts.OverrideMethod
		}
		hooks := make([]feats.PolicyHook, 0, len(spec.Enforcers))
		for i := range spec.Enforcers {
			hook := &enforcerHook{overrideMethod: overrideMethod}
			hook.hasSyscall, hook.hasSecurity = enforcerCallKinds(spec.Enforcers[i].Calls, spec.Lists)
			hooks = append(hooks, feats.PolicyHook{
				Index: i,
				Name:  strings.Join(spec.Enforcers[i].Calls, ","),
				Spec:  hook,
			})
		}
		return hooks
	})
	feats.RegisterHookFeatureRule(sectionEnforcers, feats.HookFeatureRule{
		Desc:  "enforcer",
		Feats: []bpf.FeatureProbe{bpf.SignalHelperFeature},
	})
	// By default, override return is used if available, fmod_ret
	// otherwise.
	feats.RegisterHookFeatureRule(sectionEnforcers, feats.HookFeatureRule{
		Desc: "enforcer with the default override method",
		Match: func(spec any) bool {
			h := spec.(*enforcerHook)
			return !h.usesFmodRet() && h.overrideMethod == OverrideMethodDefault
		},
		Feats: []bpf.FeatureProbe{feats.AnyFeature(bpf.OverrideReturnFeature, bpf.FmodRetSyscallFeature)},
	})
	feats.RegisterHookFeatureRule(sectionEnforcers, feats.HookFeatureRule{
		Desc: "enforcer with the override-return method",
		Match: func(spec any) bool {
			h := spec.(*enforcerHook)
			return !h.usesFmodRet() && h.overrideMethod == OverrideMethodReturn
		},
		Feats: []bpf.FeatureProbe{bpf.OverrideReturnFeature},
	})
	feats.RegisterHookFeatureRule(sectionEnforcers, feats.HookFeatureRule{
		Desc:  "enforcer with the fmod-ret method or on security_ functions",
		Match: func(spec any) bool { return spec.(*enforcerHook).usesFmodRet() },
		Feats: []bpf.FeatureProbe{bpf.FmodRetFeature},
	})
	feats.RegisterHookFeatureRule(sectionEnforcers, feats.HookFeatureRule{
		Desc: "enforcer with the fmod-ret method or on security_ functions, on syscalls",
		Match: func(spec any) bool {
			h := spec.(*enforcerHook)
			return h.usesFmodRet() && h.hasSyscall
		},
		Feats: []bpf.FeatureProbe{bpf.FmodRetSyscallFeature},
	})
}

// enforcerCallKinds returns whether the calls of an enforcer, which can be
// lists, have syscalls and security_ functions, like createEnforcerSensor.
// The calls that are neither are reported by createEnforcerSensor.
func enforcerCallKinds(calls []string, lists []v1alpha1.ListSpec) (hasSyscall, hasSecurity bool) {
	for _, call := range calls {
		syms := []string{call}
		if isL, list := isList(call, lists); isL {
			if list == nil {
				continue
			}
			if list.Type == "syscalls" {
				hasSyscall = true
				continue
			}
			syms = list.Values
		}
		for _, sym := range syms {
			switch {
			case arch.HasSyscallPrefix(sym), strings.HasPrefix(sym, "sys_"):
				hasSyscall = true
			case strings.HasPrefix(sym, "security_"):
				hasSecurity = true
			}
		}
	}
	return hasSyscall, hasSecurity
}

func enforcerMaps(load *program.Program) []*program.Map {
	edm := program.MapBuilderPolicy(EnforcerDataMapName, load)
	edm.SetMaxEntries(enforcerMapMaxEntries)
	return []*program.Map{
		edm,
		program.MapBuilderPolicy(enforcermetrics.EnforcerMissedMapName, load),
	}
}

func (kp *enforcerPolicy) enforcerGet(name string) (*enforcerHandler, bool) {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	kh, ok := kp.enforcers[name]
	return kh, ok
}

func (kp *enforcerPolicy) enforcerAdd(name string, kh *enforcerHandler) bool {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	if _, ok := kp.enforcers[name]; ok {
		return false
	}
	kp.enforcers[name] = kh
	return true
}

func (kp *enforcerPolicy) enforcerDel(name string) bool {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	if _, ok := kp.enforcers[name]; !ok {
		return false
	}
	delete(kp.enforcers, name)
	return true
}

func (kp *enforcerPolicy) PolicyHandler(
	policy tracingpolicy.TracingPolicy,
	_ policyfilter.PolicyID,
) (sensors.SensorIface, error) {
	spec := policy.TpSpec()

	if len(spec.Lists) > 0 {
		err := preValidateLists(spec.Lists)
		if err != nil {
			return nil, err
		}
	}

	if len(spec.Enforcers) > 0 {
		return kp.createEnforcerSensor(spec.Enforcers, spec.Lists, spec.Options, policy.TpName(), policy.TpNamespace(), policy.TpDomain())
	}

	return nil, nil
}

func (kp *enforcerPolicy) loadSingleEnforcerSensor(
	kh *enforcerHandler,
	bpfDir string, load *program.Program, maps []*program.Map, verbose int,
) error {
	if err := program.LoadKprobeProgramAttachMany(bpfDir, load, kh.syscallsSyms, maps, verbose); err == nil {
		logger.GetLogger().Info("Loaded enforcer sensor: " + load.Attach)
	} else {
		return err
	}
	return nil
}

func (kp *enforcerPolicy) loadMultiEnforcerSensor(
	kh *enforcerHandler,
	bpfDir string, load *program.Program, maps []*program.Map, verbose int,
) error {
	data := &program.MultiKprobeAttachData{}

	data.Symbols = append(data.Symbols, kh.syscallsSyms...)

	load.SetAttachData(data)

	if err := program.LoadMultiKprobeProgram(bpfDir, load, maps, verbose); err != nil {
		return err
	}

	logger.GetLogger().Info("Loaded enforcer sensor" + load.Attach)
	return nil
}

func (kp *enforcerPolicy) LoadProbe(args sensors.LoadProbeArgs) error {
	name, ok := args.Load.LoaderData.(string)
	if !ok {
		return fmt.Errorf("invalid loadData type: expecting string and got: %T (%v)",
			args.Load.LoaderData, args.Load.LoaderData)
	}
	kh, ok := kp.enforcerGet(name)
	if !ok {
		return fmt.Errorf("failed to get enforcer handler for '%s'", name)
	}
	if args.Load.Label == "kprobe.multi/enforcer" {
		return kp.loadMultiEnforcerSensor(kh, args.BPFDir, args.Load, args.Maps, args.Verbose)
	}
	if args.Load.Label == "kprobe/enforcer" {
		return kp.loadSingleEnforcerSensor(kh, args.BPFDir, args.Load, args.Maps, args.Verbose)
	}

	if strings.HasPrefix(args.Load.Label, "fmod_ret/") {
		return program.LoadFmodRetProgram(args.BPFDir, args.Load, args.Maps, "fmodret_enforcer", args.Verbose)
	}

	return fmt.Errorf("enforcer loader: unknown label: %s", args.Load.Label)
}

// selectOverrideMethod selects the override method from the one of the spec
// options. The bpf features each method requires are validated by the
// enforcers hook feature rules.
func selectOverrideMethod(overrideMethod OverrideMethod) OverrideMethod {
	if overrideMethod == OverrideMethodDefault {
		// by default, first try OverrideReturn and if this does not work try fmod_ret
		if bpf.HasOverrideHelper() {
			return OverrideMethodReturn
		}
		return OverrideMethodFmodRet
	}
	return overrideMethod
}

func (kp *enforcerPolicy) createEnforcerSensor(
	enforcers []v1alpha1.EnforcerSpec,
	lists []v1alpha1.ListSpec,
	opts []v1alpha1.OptionSpec,
	policyName string,
	policyNamespace string,
	policyDomain string,
) (*sensors.Sensor, error) {
	if len(enforcers) > 1 {
		return nil, errors.New("failed: we support only single enforcer sensor")
	}

	enforcer := enforcers[0]

	var hasSecurity bool

	kh := &enforcerHandler{}
	for _, call := range enforcer.Calls {
		var symsToAdd []string
		if isL, list := isList(call, lists); isL {
			if list == nil {
				return nil, fmt.Errorf("error list '%s' not found", call)
			}
			switch list.Type {
			case "syscalls":
				syms, err := getSyscallListSymbols(list)
				if err != nil {
					return nil, err
				}
				// we know that this is a list of syscalls, so no need to check them
				kh.syscallsSyms = append(kh.syscallsSyms, syms...)
				continue
			default:
				// for everything else, we just append the symbols
				symsToAdd = list.Values
			}
		} else {
			symsToAdd = []string{call}
		}

		// check and add the rest of the symbols
		for _, sym := range symsToAdd {
			switch {
			case arch.HasSyscallPrefix(sym):
			case strings.HasPrefix(sym, "sys_"):
				var err error
				sym, err = arch.AddSyscallPrefix(sym)
				if err != nil {
					return nil, err
				}
			case strings.HasPrefix(sym, "security_"):
				hasSecurity = true
			default:
				return nil, fmt.Errorf("enforcer sensor requires either syscall or security_ functions and symbol '%s' appears to be neither", sym)
			}
			kh.syscallsSyms = append(kh.syscallsSyms, sym)
		}
	}

	// register enforcer sensor
	var load *program.Program
	var progs []*program.Program
	var maps []*program.Map
	specOpts, err := getSpecOptions(opts)
	if err != nil {
		return nil, fmt.Errorf("failed to get spec options: %w", err)
	}

	// select proper override method based on configuration and spec options
	overrideMethod := specOpts.OverrideMethod

	// we can't use override return for security_* functions (kernel limitation)
	// switch to fmod_ret and warn
	if hasSecurity && overrideMethod != OverrideMethodFmodRet {
		// fail if override-return is directly requested
		if overrideMethod == OverrideMethodReturn {
			return nil, errors.New("enforcer: can't override security function with override-return")
		}
		overrideMethod = OverrideMethodFmodRet
		logger.GetLogger().Info("enforcer: forcing fmod_ret (security_* call detected)")
	}

	overrideMethod = selectOverrideMethod(overrideMethod)

	switch overrideMethod {
	case OverrideMethodReturn:
		useMulti := !specOpts.DisableKprobeMulti && !option.Config.DisableKprobeMulti && bpf.HasKprobeMulti() && !isArm()
		logger.GetLogger().Info(fmt.Sprintf("enforcer: using override return (multi-kprobe: %t)", useMulti))
		label := "kprobe/enforcer"
		prog := "bpf_enforcer.o"
		if useMulti {
			label = "kprobe.multi/enforcer"
			prog = "bpf_multi_enforcer.o"
		}
		attach := fmt.Sprintf("%d syscalls: %s", len(kh.syscallsSyms), kh.syscallsSyms)
		load = program.Builder(
			path.Join(option.Config.HubbleLib, prog),
			attach,
			label,
			"kprobe",
			"enforcer").
			SetLoaderData(policyName).
			SetPolicy(policyName)

		progs = append(progs, load)
		maps = append(maps, enforcerMaps(load)...)
	case OverrideMethodFmodRet:
		// for fmod_ret, we need one program per syscall
		logger.GetLogger().Info("enforcer: using fmod_ret")
		for _, syscallSym := range kh.syscallsSyms {
			load = program.Builder(
				path.Join(option.Config.HubbleLib, "bpf_fmodret_enforcer.o"),
				syscallSym,
				"fmod_ret/security_task_prctl",
				"fmod_ret_"+syscallSym,
				"enforcer").
				SetLoaderData(policyName).
				SetPolicy(policyName)
			progs = append(progs, load)
			maps = append(maps, enforcerMaps(load)...)
		}
	default:
		return nil, fmt.Errorf("unexpected override method: %d", overrideMethod)
	}

	if ok := kp.enforcerAdd(policyName, kh); !ok {
		return nil, fmt.Errorf("failed to add enforcer: '%s'", policyName)
	}

	logger.GetLogger().Info(fmt.Sprintf("Added enforcer sensor '%s'", policyName))

	return &sensors.Sensor{
		Name:      "__enforcer__",
		Progs:     progs,
		Maps:      maps,
		Policy:    policyName,
		Namespace: policyNamespace,
		Domain:    policyDomain,
		DestroyHook: func() error {
			if ok := kp.enforcerDel(policyName); !ok {
				logger.GetLogger().Info(fmt.Sprintf("Failed to clean up enforcer sensor '%s'", policyName))
			} else {
				logger.GetLogger().Info(fmt.Sprintf("Cleaned up enforcer sensor '%s'", policyName))
			}
			return nil
		},
	}, nil
}
