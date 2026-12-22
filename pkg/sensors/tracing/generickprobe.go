// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	ciliumbtf "github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	lru "github.com/hashicorp/golang-lru/v2"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	tetragonapi "github.com/cilium/tetragon/pkg/api"
	"github.com/cilium/tetragon/pkg/api/ops"
	"github.com/cilium/tetragon/pkg/api/processapi"
	api "github.com/cilium/tetragon/pkg/api/tracingapi"
	"github.com/cilium/tetragon/pkg/arch"
	"github.com/cilium/tetragon/pkg/asm"
	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/btf"
	"github.com/cilium/tetragon/pkg/celbpf"
	"github.com/cilium/tetragon/pkg/cgtracker"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/eventhandler"
	"github.com/cilium/tetragon/pkg/grpc/tracing"
	"github.com/cilium/tetragon/pkg/idtable"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/ksyms"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/logger/logfields"
	"github.com/cilium/tetragon/pkg/observer"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/selectors"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/base"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/sensors/unloader"

	gt "github.com/cilium/tetragon/pkg/generictypes"
)

type observerKprobeSensor struct {
	name string
}

func init() {
	kprobe := &observerKprobeSensor{
		name: "kprobe sensor",
	}
	sensors.RegisterProbeType("generic_kprobe", kprobe)
	observer.RegisterEventHandlerAtInit(ops.MSG_OP_GENERIC_KPROBE, handleGenericKprobe)
}

type kprobeSelectors struct {
	entry *selectors.KernelSelectorState
	retrn *selectors.KernelSelectorState
}

type kprobeLoadArgs struct {
	selectors kprobeSelectors
	retprobe  bool
	syscall   bool
	config    *api.EventConfig
}

// internal genericKprobe info
type genericKprobe struct {
	loadArgs kprobeLoadArgs
	// Index 0 is function entry; index 1 is function return.
	multiMaps         [2]map[string]*program.Map
	argSigPrinters    []argPrinter
	argReturnPrinters []argPrinter
	funcName          string
	instance          InstanceID

	// for kprobes that have a retprobe, we maintain the enter events in
	// the map, so that we can merge them when the return event is
	// generated. The events are maintained in the map below, using
	// the retprobe_id (thread_id) and the enter ktime as the key.
	pendingEvents *lru.Cache[pendingEventKey, pendingEvent[*tracing.MsgGenericKprobeUnix]]

	tableId idtable.EntryID

	// for kprobes that have a GetUrl or DnsLookup action, we store the table of arguments.
	actionArgs idtable.Table

	// policyName is the name of the policy that this tracepoint belongs to
	policyName string

	// message field of the Tracing Policy
	message string

	// tags field of the Tracing Policy
	tags []string

	// is there override defined for the kprobe
	hasOverride bool

	// is there selector defined for the kprobe
	hasSelector bool

	// sensor specific data that we need when we process event, so it's
	// unique for each kprobeEntry when we use single kprobes and it's
	// ont global instance when we use kprobe multi
	data *genericStackTraceData

	// Does this kprobe is using stacktraces? Note that as specified in the
	// above data field comment, the map is global for multikprobe and unique
	// for each kprobe when using single kprobes.
	hasStackTrace bool

	customHandler eventhandler.Handler
}

func (g *genericKprobe) SetID(id idtable.EntryID) {
	g.tableId = id
}

func (g *genericKprobe) LogAttrs(level slog.Level, msg string, attrs ...slog.Attr) {
	attrs = append(attrs,
		slog.Attr{Key: "policy_name", Value: slog.StringValue(g.policyName)},
		slog.Attr{Key: "func_name", Value: slog.StringValue(g.funcName)},
	)
	logger.GetLogger().LogAttrs(context.Background(), level, msg, attrs...)
}

var (
	// genericKprobeTable is a global table that maintains information for generic kprobes
	genericKprobeTable idtable.Table
)

func genericKprobeTableGet(id idtable.EntryID) (*genericKprobe, error) {
	entry, err := genericKprobeTable.GetEntry(id)
	if err != nil {
		return nil, fmt.Errorf("getting entry from genericKprobeTable failed with: %w", err)
	}
	val, ok := entry.(*genericKprobe)
	if !ok {
		return nil, fmt.Errorf("getting entry from genericKprobeTable failed with: got invalid type: %T (%v)", entry, entry)
	}
	return val, nil
}

var (
	MaxFilterIntArgs = 8
)

func getProgramSelector(load *program.Program, kprobeEntry *genericKprobe) *selectors.KernelSelectorState {
	if kprobeEntry != nil {
		if load.RetProbe {
			return kprobeEntry.loadArgs.selectors.retrn
		}
		return kprobeEntry.loadArgs.selectors.entry
	}
	return nil
}

// A multi-kprobe sensor owns the policy maps and links to the shared programs.
func createMultiKprobeSensor(polInfo *policyInfo, multiIDs []idtable.EntryID, loadData *multiKprobeLoadData, has hasMaps) ([]*program.Program, []*program.Map, error) {
	loadProgName, loadProgRetName := config.GenericKprobeObjs(true)
	load := program.Builder(
		path.Join(option.Config.HubbleLib, loadProgName),
		fmt.Sprintf("kprobe_multi (%d functions)", len(multiIDs)),
		"kprobe.multi/generic_kprobe",
		"multi_kprobe",
		"generic_kprobe").
		SetPolicy(polInfo.name)

	progs := []*program.Program{load}

	configMap := program.MapBuilderProgram("config_map", load)
	configMap.SetMaxEntries(len(multiIDs))
	filterMap := program.MapBuilderProgram("filter_map", load)
	filterMap.SetMaxEntries(len(multiIDs))

	maps := []*program.Map{configMap, filterMap}
	var multiRetIDs []idtable.EntryID
	data := &genericStackTraceData{}
	for _, id := range multiIDs {
		gk, err := genericKprobeTableGet(id)
		if err != nil {
			return nil, nil, err
		}
		gk.data = data
		has.stackTrace = has.stackTrace || gk.hasStackTrace
		if gk.loadArgs.retprobe {
			multiRetIDs = append(multiRetIDs, id)
		}
		maps = append(maps, createMultiKprobeHookMaps(load, gk)...)
	}
	if len(loadData.scopes) != len(multiIDs)+len(multiRetIDs) {
		return nil, nil, errors.New("multi-kprobe scope reservation does not match the policy hooks")
	}
	loadData.entryIDs = multiIDs
	loadData.returnIDs = multiRetIDs
	load.SetLoaderData(loadData)

	if len(multiRetIDs) != 0 {
		loadret := program.Builder(
			path.Join(option.Config.HubbleLib, loadProgRetName),
			fmt.Sprintf("%d retkprobes", len(multiRetIDs)),
			"kprobe.multi/generic_retkprobe",
			"multi_retkprobe",
			"generic_kprobe").
			SetRetProbe(true).
			SetLoaderData(loadData).
			SetPolicy(polInfo.name)

		progs = append(progs, loadret)
		retConfigMap := program.MapBuilderProgram("config_map", loadret)
		retConfigMap.SetMaxEntries(len(multiRetIDs))
		retFilterMap := program.MapBuilderProgram("filter_map", loadret)
		retFilterMap.SetMaxEntries(len(multiRetIDs))

		maps = append(maps, retConfigMap, retFilterMap)
		for _, id := range multiRetIDs {
			gk, err := genericKprobeTableGet(id)
			if err != nil {
				return nil, nil, err
			}
			maps = append(maps, createMultiKprobeHookMaps(loadret, gk)...)
		}
		maps = append(maps, program.MapBuilderSensor("retprobe_map", progs...))
	}

	// Each hook's entries in the shared outer maps point to the
	// same mutable policy maps.
	socktrack := program.MapBuilderSensor("socktrack_map", progs...)
	if has.sockTrack {
		socktrack.SetMaxEntries(socktrackMapMaxEntries)
	}
	maps = append(maps, socktrack)

	ratelimitMap := program.MapBuilderSensor("ratelimit_map", progs...)
	if has.rateLimit {
		ratelimitMap.SetMaxEntries(ratelimitMapMaxEntries)
	}
	maps = append(maps, ratelimitMap)

	if has.override {
		overrideTasksMap := program.MapBuilderSensor("override_tasks", load)
		overrideTasksMap.SetMaxEntries(overrideMapMaxEntries)
		maps = append(maps, overrideTasksMap)
	}

	if has.enforcer {
		maps = append(maps, enforcerMapsUser(load)...)
	}

	maps = append(maps, polInfo.policyConfMap(load), polInfo.selectorStatsMap(load))

	if len(polInfo.stateIDs) != 0 {
		maps = append(maps, polInfo.policyStateMaps(load)...)
	}

	if has.stackTrace {
		stackTraceMap := program.MapBuilderSensor("stack_trace_map", progs...)
		stackTraceMap.SetMaxEntries(stackTraceMapMaxEntries)
		maps = append(maps, stackTraceMap)
		data.stackTraceMap = stackTraceMap
	}

	for _, m := range maps {
		configureMultiKprobeMap(m)
	}

	return progs, maps, nil
}

func validateKprobeType(ty string) error {
	invalidArgTypes := []string{"auto", "syscall64"}
	if slices.Contains(invalidArgTypes, ty) {
		return fmt.Errorf("type '%s' is invalid for kprobes", ty)
	}
	return nil
}

type kpValidateInfo struct {
	calls        []string
	syscall      bool
	ignore       bool
	ignoredCount int
}

// ErrOverrideZeroArgError is returned for an Override with argError 0 on a
// security_ hook.
var ErrOverrideZeroArgError = errors.New("argError 0 is not supported for Override on security_ hooks")

func validateOverride(
	f *v1alpha1.KProbeSpec,
	funcName string,
) error {
	isSecurityFunc := strings.HasPrefix(funcName, "security_")

	if isSecurityFunc {
		// LSM functions
		// fmod_ret only skips the function when the program returns non-zero,
		// so an argError of 0 would let the function run as if not overridden.
		for i, selector := range f.Selectors {
			for j, action := range selector.MatchActions {
				if selectors.ActionTypeFromString(action.Action) == selectors.ActionTypeOverride && action.ArgError == 0 {
					return fmt.Errorf("selectors[%d].matchActions[%d]: %w, fmod_ret treats a 0 return value as \"call the function\" so '%s' would run as if not overridden", i, j, ErrOverrideZeroArgError, funcName)
				}
			}
		}

		if !bpf.HasModifyReturn() {
			return errors.New("override action not supported on security_ hooks, fmod_ret not available")
		}
	} else if f.Syscall {
		if !bpf.HasOverrideHelper() {
			return errors.New("override action not supported on syscalls, bpf_override_return helper not available")
		}
	} else {
		return errors.New("override action can be used only with syscalls and security_ hooks")
	}

	return nil
}

func preValidateKprobe(
	log logger.FieldLogger,
	f *v1alpha1.KProbeSpec,
	ks *ksyms.Ksyms,
	btfobj *btf.Spec,
	lists []v1alpha1.ListSpec,
) (*kpValidateInfo, error) {
	isSyscall := f.Syscall
	var calls []string
	// the f.Call is either defined as list:NAME
	// or specifies directly the function
	if isL, list := isList(f.Call, lists); isL {
		if list == nil {
			return nil, fmt.Errorf("error list '%s' not found", f.Call)
		}
		var err error
		calls, err = getListSymbols(list)
		if err != nil {
			return nil, fmt.Errorf("failed to get symbols from list '%s': %w", f.Call, err)
		}
		if isSyscallListType(list.Type) {
			isSyscall = true
		}
	} else {
		calls = []string{f.Call}
		if f.Syscall {
			// modifying f.Call directly since BTF validation
			// later will use v1alpha1.KProbeSpec object
			prefixedName, err := arch.AddSyscallPrefix(f.Call)
			if err != nil {
				log.Warn("kprobe spec pre-validation of syscall prefix failed, continuing with original name", logfields.Error, err)
			} else {
				calls[0] = prefixedName
			}
		}
	}

	for sid, selector := range f.Selectors {
		for mid, matchAction := range selector.MatchActions {
			if (matchAction.KernelStackTrace || matchAction.UserStackTrace) && matchAction.Action != "Post" {
				return nil, fmt.Errorf("kernelStackTrace or userStackTrace can only be used along Post action: got (kernelStackTrace/userStackTrace) enabled in selectors[%d].matchActions[%d] with action '%s'", sid, mid, matchAction.Action)
			}
		}
	}

	retCalls := make([]string, 0, len(calls))
	ignored := 0
	for idx, call := range calls {
		var warn *btf.ValidationWarnError
		var failed *btf.ValidationFailedError

		// Now go over BTF validation
		err := btf.ValidateKprobeSpec(btfobj, call, f, ks)
		switch {
		case err == nil:
		case errors.As(err, &warn):
			log.Warn("kprobe spec pre-validation issued a warning, but will continue with loading", logfields.Error, warn)
		case errors.As(err, &failed):
			if f.Ignore != nil && f.Ignore.CallNotFound && errors.Is(err, ciliumbtf.ErrNotFound) {
				log.Info("kprobe call ignored because it was not found", "idx", idx, "call", call)
				ignored++
				continue
			}
			return nil, fmt.Errorf("kprobe spec pre-validation failed: %w", failed)
		default:
			log.Warn("kprobe spec pre-validation returned an error, but will continue with loading", logfields.Error, err)
		}
		retCalls = append(retCalls, call)
	}

	for idxArg, arg := range f.Args {
		if err := validateKprobeType(arg.Type); err != nil {
			return nil, fmt.Errorf("args[%d].type: %w", idxArg, err)
		}
	}

	return &kpValidateInfo{
		calls:        retCalls,
		syscall:      isSyscall,
		ignore:       ignored == len(calls), // if all calls were ignored, ignore the whole kprobe
		ignoredCount: ignored,
	}, nil
}

// preValidateKprobes pre-validates the semantics and BTF information of a Kprobe spec
// Furthermore, it does some preprocessing of the calls and returns one kpValidateInfo struct per
// kprobe. It also validates that if any selector uses NotifyEnforcer action, the spec contains enforcers.
func preValidateKprobes(log logger.FieldLogger, kprobes []v1alpha1.KProbeSpec, lists []v1alpha1.ListSpec, enforcers []v1alpha1.EnforcerSpec) ([]*kpValidateInfo, error) {
	btfobj, err := btf.NewBTF()
	if err != nil {
		return nil, err
	}

	// validate lists first
	err = preValidateLists(lists)
	if err != nil {
		return nil, err
	}

	// get kernel symbols
	ks, err := ksyms.KernelSymbols()
	if err != nil {
		return nil, fmt.Errorf("validateKprobeSpec: ksyms.KernelSymbols: %w", err)
	}

	// If the NotifyEnforcer action is specified, there must be at least one enforcer.
	for _, kprobe := range kprobes {
		if selectors.HasNotifyEnforcerAction(kprobe.Selectors) {
			if len(enforcers) == 0 {
				return nil, errors.New("NotifyEnforcer action specified, but spec contains no enforcers")
			}
		}
	}

	ret := make([]*kpValidateInfo, len(kprobes))
	for i := range kprobes {
		var err error
		ret[i], err = preValidateKprobe(log, &kprobes[i], ks, btfobj, lists)
		if err != nil {
			return nil, fmt.Errorf("error in spec.kprobes[%d]: %w", i, err)
		}
	}

	return ret, nil
}

type addKprobeIn struct {
	useMulti      bool
	fentry        bool
	sensorPath    string
	policyName    string
	policyID      policyfilter.PolicyID
	customHandler eventhandler.Handler
	celExprs      *selectors.CelExprFunctions
	stateIDs      map[string]selectors.StateInfo
	selStatsBase  uint32
}

type hasMaps struct {
	stackTrace bool
	rateLimit  bool
	enforcer   bool
	override   bool
	sockTrack  bool
	selector   bool
	fentry     bool

	// fentry process_call_heap (and friends) size override
	fentryHeapSize int
}

// hasMapsSetup setups the has maps for the per policy maps. The per kprobe maps
// are setup later in createSingleKprobeSensor or createMultiKprobeSensor.
func hasMapsSetup(spec *v1alpha1.TracingPolicySpec, kprobes []v1alpha1.KProbeSpec, fentry bool) hasMaps {
	has := hasMaps{fentry: fentry}
	for _, kprobe := range kprobes {
		has.enforcer = has.enforcer || len(spec.Enforcers) != 0
		has.rateLimit = has.rateLimit || selectors.HasRateLimit(kprobe.Selectors)
		has.sockTrack = has.sockTrack || selectors.HasSockTrack(&kprobe)
		has.override = has.override || selectors.HasOverride(kprobe.Selectors)
		has.selector = has.selector || selectors.HasSelector(&kprobe)
	}
	return has
}

func isArm() bool {
	return runtime.GOARCH == "arm64"
}

type attachType int

const (
	kprobe attachType = iota
	fentry
)

func isFentry(typ attachType) bool {
	return typ == fentry
}

func createGenericKprobeSensor(
	spec *v1alpha1.TracingPolicySpec,
	name string,
	polInfo *policyInfo,
	valInfo []*kpValidateInfo,
	typ attachType,
) (_ *sensors.Sensor, err error) {
	var progs []*program.Program
	var maps []*program.Map
	var ids []idtable.EntryID
	var celExprs *selectors.CelExprFunctions
	var kprobes []v1alpha1.KProbeSpec
	var statuses []*tetragon.HookStatus

	fentry := isFentry(typ)

	if fentry {
		kprobes = spec.Fentries
	} else {
		kprobes = spec.KProbes
	}

	has := hasMapsSetup(spec, kprobes, fentry)

	if fentry {
		has.fentryHeapSize = polInfo.specOpts.FentryHeapSize
	}

	// Multi always attaches to the base runtime shared across policies.
	useMulti := !fentry && kprobeMultiEnabled(polInfo.specOpts.DisableKprobeMulti)
	if useMulti && isArm() {
		// ARM cannot use bpf_override_return with kprobe.multi. Security
		// hooks use a separate fmod_ret program and can still share kprobes.
		if has.enforcer {
			useMulti = false
		}
		for i, probe := range kprobes {
			if !selectors.HasOverride(probe.Selectors) {
				continue
			}
			for _, call := range valInfo[i].calls {
				if !strings.HasPrefix(call, "security_") {
					useMulti = false
				}
			}
		}
	}

	var loadData *multiKprobeLoadData
	if useMulti {
		loadData = reserveMultiKprobeScopes(polInfo.name, kprobes, valInfo)
		useMulti = loadData != nil
	}
	if useMulti {
		defer func() {
			if err != nil {
				loadData.releaseScopes()
			}
		}()
		// CEL code is shared; selector map IDs stay local to each hook.
		celExprs = &selectors.CelExprFunctions{}
	}

	in := addKprobeIn{
		useMulti:      useMulti,
		fentry:        fentry,
		sensorPath:    name,
		policyID:      polInfo.policyID,
		policyName:    polInfo.name,
		customHandler: polInfo.customHandler,
		celExprs:      celExprs,
		stateIDs:      polInfo.stateIDs,
	}

	var selectorStatsBase uint32
	dups := NewDupInstance()

	for i := range kprobes {
		// Selectors macros are expanded in PolicyHandler, so actions added by
		// macros are rejected too.
		// TODO support enforcement for fentries
		if isFentry(typ) && selectors.HasEnforcementAction(kprobes[i].Selectors) {
			return nil, ErrFentryEnforcement
		}
		if err := validateSubStringSelectorFeatures(kprobes[i].Selectors); err != nil {
			return nil, fmt.Errorf("validate selectors: %w", err)
		}
		if err := validateSignalActions(kprobes[i].Selectors); err != nil {
			return nil, fmt.Errorf("validate selectors: %w", err)
		}
		if err := validateReturnArgsActions(kprobes[i].Selectors); err != nil {
			return nil, fmt.Errorf("validate selectors: %w", err)
		}
		if err := validateReturnSelectors(kprobes[i].Selectors, kprobes[i].Return); err != nil {
			return nil, fmt.Errorf("validate selectors: %w", err)
		}
		if err := validateKprobeReturnOverride(kprobes[i].Selectors); err != nil {
			return nil, fmt.Errorf("validate selectors: %w", err)
		}

		in.selStatsBase = selectorStatsBase
		selectorStatsBase += uint32(len(kprobes[i].Selectors))

		hookStatus := &tetragon.HookStatus{
			State:           tetragon.HookState_STATUS_UNSPECIFIED,
			HookDescription: kprobes[i].Call,
			Section:         "kprobes",
			HookIdx:         uint32(i),
		}

		statuses = append(statuses, hookStatus)

		if valInfo[i].ignore {
			hookStatus.State = tetragon.HookState_STATUS_CALL_NOT_FOUND
			continue
		}
		syms := valInfo[i].calls
		syscall := valInfo[i].syscall
		// Syscall flag might be changed in list definition
		kprobes[i].Syscall = syscall

		for _, sym := range syms {
			id, err := addKprobe(sym, dups.GetID(sym), &kprobes[i], &in, has)
			if err != nil {
				return nil, err
			}
			ids = append(ids, id)
		}
		if valInfo[i].ignoredCount == 0 {
			hookStatus.State = tetragon.HookState_STATUS_LOADED
		} else {
			hookStatus.State = tetragon.HookState_STATUS_PARTIAL_CALL_NOT_FOUND
		}
	}

	if len(ids) != 0 {
		if useMulti {
			progs, maps, err = createMultiKprobeSensor(polInfo, ids, loadData, has)
		} else {
			progs, maps, err = createSingleKprobeSensor(polInfo, ids, has)
		}

		if err != nil {
			return nil, err
		}

		maps = append(maps, program.MapUserFrom(base.ExecveMap))
		if config.EnableV511Progs() && !option.Config.UsePerfRingBuffer {
			maps = append(maps, program.MapUserFrom(base.RingBufEvents))
		}

		if option.Config.ParentsMapEnabled {
			maps = append(maps, program.MapUserFrom(base.ParentBinariesMap))
		}
	}

	return &sensors.Sensor{
		Name:      name,
		Progs:     progs,
		Maps:      maps,
		Policy:    polInfo.name,
		Namespace: polInfo.namespace,
		Domain:    polInfo.domain,
		DestroyHook: func() error {
			// Keep the reservation across disable and re-enable.
			loadData.releaseScopes()
			var errs error

			for _, id := range ids {
				gk, err := genericKprobeTableGet(id)
				if err != nil {
					errs = errors.Join(errs, err)
					continue
				}

				if err = selectors.CleanupKernelSelectorState(gk.loadArgs.selectors.entry); err != nil {
					errs = errors.Join(errs, err)
				}

				_, err = genericKprobeTable.RemoveEntry(id)
				if err != nil {
					errs = errors.Join(errs, err)
				}
			}
			return errs
		},
		Statuses:        statuses,
		NoHooksAttached: len(ids) == 0,
	}, nil
}

func initEventConfig() *api.EventConfig {
	return &api.EventConfig{
		ArgIndex: [api.EventConfigMaxArgs]int32{-1, -1, -1, -1, -1},
	}
}

// addKprobe will, amongst other things, create a generic kprobe entry and add
// it to the genericKprobeTable. The caller should make sure that this entry is
// properly removed on kprobe removal.
func addKprobe(funcName string, instance InstanceID, f *v1alpha1.KProbeSpec, in *addKprobeIn, has hasMaps) (id idtable.EntryID, err error) {
	var argSigPrinters []argPrinter
	var argReturnPrinters []argPrinter
	var setRetprobe bool
	var argRetprobe *v1alpha1.KProbeArg // holds pointer to arg for return handler
	var argRetprobeIdx int
	var allBTFArgs [api.EventConfigMaxArgs][api.MaxBTFArgDepth]api.ConfigBTFArg

	errFn := func(err error) (idtable.EntryID, error) {
		return idtable.UninitializedEntryID, err
	}

	if f == nil {
		return errFn(errors.New("error adding kprobe, the kprobe spec is nil"))
	}

	eventConfig := initEventConfig()
	eventConfig.PolicyID = uint32(in.policyID)
	eventConfig.SelStatsBase = in.selStatsBase
	if len(f.ReturnArgAction) > 0 {
		if !config.EnableLargeProgs() {
			return errFn(errors.New("ReturnArgAction requires kernel >=5.3"))
		}
		actionID := selectors.ActionTypeFromString(f.ReturnArgAction)
		if actionID == selectors.ActionTypeInvalid {
			return errFn(fmt.Errorf("ReturnArgAction type '%s' unsupported", f.ReturnArgAction))
		}
		if actionID != selectors.ActionTypeTrackSock && actionID != selectors.ActionTypeUntrackSock {
			return errFn(fmt.Errorf("ReturnArgAction type '%s' unsupported; omit returnArgAction or use 'TrackSock'/'UntrackSock'", f.ReturnArgAction))
		}
		eventConfig.ArgReturnAction = actionID
	}

	if selectors.HasOverride(f.Selectors) {
		if err := validateOverride(f, funcName); err != nil {
			return errFn(fmt.Errorf("override validation failed: %w", err))
		}
	}

	if in.useMulti && instance > 0 {
		return errFn(fmt.Errorf("error: can't have multiple instances of same symbol '%s' with kprobe_multi, use --disable-kprobe-multi option",
			funcName))
	}

	msgField, err := getPolicyMessage(f.Message)
	if errors.Is(err, ErrMsgSyntaxShort) || errors.Is(err, ErrMsgSyntaxEscape) {
		return errFn(fmt.Errorf("error: '%w'", err))
	} else if errors.Is(err, ErrMsgSyntaxLong) {
		logger.GetLogger().Warn(fmt.Sprintf("TracingPolicy 'message' field too long, truncated to %d characters", TpMaxMessageLen), "policy-name", in.policyName)
	}

	tagsField, err := GetPolicyTags(f.Tags)
	if err != nil {
		return errFn(fmt.Errorf("error: '%w'", err))
	}

	addArg := func(j int, a *v1alpha1.KProbeArg, data bool) error {
		// First try userspace types
		var argType int
		userArgType := gt.GenericUserTypeFromString(a.Type)

		if userArgType != gt.GenericInvalidType {
			// This is a userspace type, map it to kernel type
			argType = gt.GenericUserToKernelType(userArgType)
		} else {
			argType = gt.GenericTypeFromString(a.Type)
		}

		var (
			regArg api.ConfigRegArg
			ok     bool
		)

		if hasPtRegsSource(a) {
			regArg.Offset, regArg.Size, ok = asm.RegOffsetSize(a.Resolve)
			if !ok {
				return fmt.Errorf("error: Failed to retrieve register argument '%s'", a.Resolve)
			}
		} else if a.Resolve != "" && j < api.EventConfigMaxArgs {
			if !bpf.HasProgramLargeSize() {
				return errors.New("error: Resolve flag can't be used for your kernel version. Please update to version 5.4 or higher or disable Resolve flag")
			}
			lastBTFType, btfArg, err := resolveBTFArg(f.Call, a, false)
			if err != nil {
				return fmt.Errorf("error on hook %q for index %d : %w", f.Call, a.Index, err)
			}
			allBTFArgs[j] = btfArg
			argType = findTypeFromBTFType(a, lastBTFType)
		}

		if argType == gt.GenericInvalidType {
			return fmt.Errorf("Arg(%d) type '%s' unsupported", j, a.Type)
		}

		if a.MaxData {
			if argType != gt.GenericCharBuffer {
				logger.GetLogger().Warn("maxData flag is ignored (supported for char_buf type)")
			}
			if !config.EnableLargeProgs() {
				logger.GetLogger().Warn("maxData flag is ignored (supported from large programs)")
			}
			if a.ReturnCopy {
				logger.GetLogger().Warn("maxData flag is ignored (not supported with returnCopy)")
			}
		}
		argMValue, err := getMetaValue(a)
		if err != nil {
			return err
		}
		if argReturnCopy(argMValue) {
			argRetprobe = &f.Args[j]
			argRetprobeIdx = j
		}
		if a.Index >= api.MaxAccessibleArgs {
			return fmt.Errorf("error add arg: ArgType %s Index %d out of bounds",
				a.Type, int(a.Index))
		}
		eventConfig.ArgType[j] = int32(argType)
		eventConfig.ArgMeta[j] = uint32(argMValue)
		eventConfig.ArgIndex[j] = int32(a.Index)
		eventConfig.RegArg[j] = regArg

		// With returnCopy, the entry event only carries CharBufSavedForRetprobe
		// and the buffer is copied on return without maxData. Without large
		// programs, BPF ignores maxData.
		maxData := a.MaxData && !argReturnCopy(argMValue) && config.EnableLargeProgs()
		argP := argPrinter{
			index:    j,
			ty:       argType,
			userType: userArgType,
			maxData:  maxData,
			label:    a.Label,
			data:     data,
		}
		argSigPrinters = append(argSigPrinters, argP)

		pathArgWarning(a.Index, argType, f.Selectors)
		return nil
	}

	if len(f.Args)+len(f.Data) > api.EventConfigMaxArgs {
		return errFn(fmt.Errorf("too many arguments, max %d: args(%d) data(%d)", api.EventConfigMaxArgs, len(f.Args), len(f.Data)))
	}

	var j int

	// Parse Arguments
	for _, arg := range f.Args {
		if arg.Source != "" {
			return errFn(fmt.Errorf("standard argument is not allowed to have source configured, current value: '%s'", arg.Source))
		}
		if err := addArg(j, &arg, false); err != nil {
			return errFn(err)
		}
		j = j + 1
	}

	// Parse Data
	for _, data := range f.Data {
		if !hasCurrentTaskSource(&data) && !hasPtRegsSource(&data) {
			return errFn(fmt.Errorf("data argument has wrong source '%s'", data.Source))
		}
		if data.Resolve == "" {
			return errFn(errors.New("data argument missing 'resolve' setup"))
		}
		if err := addArg(j, &data, true); err != nil {
			return errFn(err)
		}
		j = j + 1
	}

	eventConfig.BTFArg = allBTFArgs

	// Parse ReturnArg, we have two types of return arg parsing. We
	// support populating a kprobe buffer from kretprobe hooks. This
	// is used to capture data that is populated by the function hoooked.
	// For example Read calls supply a buffer to the syscall, but we
	// wont have its contents until kretprobe is run. The other type is
	// the f.Return case. These capture the return value of the function
	// without context from the kprobe hook. The BTF argument 'argreturn'
	// instructs the BPF kretprobe program which type of copy to use. And
	// argReturnPrinters tell golang printer piece how to print the event.
	if f.Return {
		if f.ReturnArg == nil {
			return errFn(errors.New("ReturnArg not specified with Return=true"))
		}
		argType := gt.GenericTypeFromString(f.ReturnArg.Type)
		if argType == gt.GenericInvalidType {
			if f.ReturnArg.Type == "" {
				return errFn(errors.New("ReturnArg not specified with Return=true"))
			}
			return errFn(fmt.Errorf("ReturnArg type '%s' unsupported", f.ReturnArg.Type))
		}
		eventConfig.ArgReturn = int32(argType)
		argP := argPrinter{index: api.ReturnArgIndex, ty: argType}
		argReturnPrinters = append(argReturnPrinters, argP)
	} else {
		eventConfig.ArgReturn = int32(gt.GenericUnsetType)
	}

	if argRetprobe != nil {
		setRetprobe = true

		argType := gt.GenericTypeFromString(argRetprobe.Type)
		eventConfig.ArgReturnCopy = int32(argType)

		argP := argPrinter{index: argRetprobeIdx, ty: argType, label: argRetprobe.Label}
		argReturnPrinters = append(argReturnPrinters, argP)
	} else {
		eventConfig.ArgReturnCopy = int32(gt.GenericUnsetType)
	}

	// Write attributes into BTF ptr for use with load
	if !setRetprobe {
		setRetprobe = f.Return
	}

	// The fexit program reads the return value with bpf_get_func_ret, so
	// it fails to load without it.
	if in.fentry && setRetprobe && !bpf.HasGetFuncRetHelper() {
		return errFn(errors.New("fentry return probes (return: true or a returnCopy argument) require the bpf_get_func_ret helper (kernel >= 5.17)"))
	}

	if f.Syscall {
		eventConfig.Syscall = 1
	} else {
		eventConfig.Syscall = 0
	}

	// create a new entry on the table, and pass its id to BPF-side
	// so that we can do the matching at event-generation time
	kprobeEntry := genericKprobe{
		loadArgs: kprobeLoadArgs{
			retprobe: setRetprobe,
			syscall:  f.Syscall,
			config:   eventConfig,
		},
		argSigPrinters:    argSigPrinters,
		argReturnPrinters: argReturnPrinters,
		funcName:          funcName,
		instance:          instance,
		pendingEvents:     nil,
		tableId:           idtable.UninitializedEntryID,
		policyName:        in.policyName,
		hasOverride:       selectors.HasOverride(f.Selectors),
		hasSelector:       selectors.HasSelector(f),
		customHandler:     in.customHandler,
		message:           msgField,
		tags:              tagsField,
		hasStackTrace:     selectors.HasStackTrace(f.Selectors),
	}

	// Parse Filters into kernel filter logic
	kprobeEntry.loadArgs.selectors.entry, err = selectors.InitKernelSelectorState(&selectors.KernelSelectorArgs{
		Selectors:      f.Selectors,
		Args:           f.Args,
		Data:           f.Data,
		ActionArgTable: &kprobeEntry.actionArgs,
		CelExprs:       in.celExprs,
		StateIDs:       in.stateIDs,
	})
	if err != nil {
		return errFn(err)
	}

	if f.Return {
		kprobeEntry.loadArgs.selectors.retrn, err = selectors.InitKernelReturnSelectorState(f.Selectors, f.ReturnArg,
			&kprobeEntry.actionArgs, nil, nil, in.stateIDs)
		if err != nil {
			return errFn(err)
		}
	}

	kprobeEntry.pendingEvents, err = lru.New[pendingEventKey, pendingEvent[*tracing.MsgGenericKprobeUnix]](option.Config.RetprobesCacheSize)
	if err != nil {
		return errFn(err)
	}

	genericKprobeTable.AddEntry(&kprobeEntry)
	eventConfig.FuncId = uint32(kprobeEntry.tableId.ID)

	logger.GetLogger().
		Info("Added kprobe", "return", setRetprobe, "function", kprobeEntry.funcName,
			"override", kprobeEntry.hasOverride, "enforcer", has.enforcer)

	return kprobeEntry.tableId, nil
}

func createKprobeSensorFromEntry(polInfo *policyInfo, kprobeEntry *genericKprobe,
	progs []*program.Program, maps []*program.Map, has hasMaps) ([]*program.Program, []*program.Map) {
	loadProgName, loadProgRetName := config.GenericKprobeObjs(false)
	isSecurityFunc := strings.HasPrefix(kprobeEntry.funcName, "security_")

	pinProg := kprobeEntry.instance.PinProg(kprobeEntry.funcName)

	var load *program.Program

	if has.fentry {
		data := &program.TracingAttachData{
			AttachTo: kprobeEntry.funcName,
		}

		loadProgName, loadProgRetName = config.GenericTracingObjs()

		load = program.Builder(
			path.Join(option.Config.HubbleLib, loadProgName),
			kprobeEntry.funcName,
			"fentry/generic_fentry",
			pinProg,
			"generic_fentry").
			SetAttachData(data)

		tailCalls := program.MapBuilderProgram("fentry_calls", load)
		maps = append(maps, tailCalls)
	} else {
		load = program.Builder(
			path.Join(option.Config.HubbleLib, loadProgName),
			kprobeEntry.funcName,
			"kprobe/generic_kprobe",
			pinProg,
			"generic_kprobe")

		tailCalls := program.MapBuilderProgram("kprobe_calls", load)
		maps = append(maps, tailCalls)
	}

	load.SetPolicy(kprobeEntry.policyName)
	load.SetLoaderData(kprobeEntry.tableId)
	load.Override = kprobeEntry.hasOverride

	if load.Override {
		load.OverrideFmodRet = isSecurityFunc && bpf.HasModifyReturn()
	}
	progs = append(progs, load)

	configMap := program.MapBuilderProgram("config_map", load)
	maps = append(maps, configMap)

	filterMap := program.MapBuilderProgram("filter_map", load)
	maps = append(maps, filterMap)

	workloadsMap := program.MapBuilderProgram("workloads_map", load)
	maps = append(maps, workloadsMap)

	if has.selector {
		state := getProgramSelector(load, kprobeEntry)
		maps = append(maps, createSelectorMaps(load, state, len(state.SubStrings()), matchBinariesMaxEntries(state))...)
	}

	if kprobeEntry.loadArgs.retprobe {
		retProbe := program.MapBuilderSensor("retprobe_map", load)
		maps = append(maps, retProbe)
	}

	if has.fentry {
		maps = append(maps, getHeapMaps("fentry_", option.Config.FentryHeapSize, has.fentryHeapSize, load)...)
	} else {
		callHeap := program.MapBuilderSensor("process_call_heap", load)
		maps = append(maps, callHeap)
	}

	// loading the stack trace map in any case so that it does not end up as an
	// anonymous map (as it's always used by the BPF prog) and is clearly linked
	// to tetragon
	if stackTraceMap := createStackTraceMap(has.stackTrace, load); stackTraceMap != nil {
		maps = append(maps, stackTraceMap)
		kprobeEntry.data.stackTraceMap = stackTraceMap
	}

	if config.EnableLargeProgs() {
		socktrack := program.MapBuilderSensor("socktrack_map", load)
		if has.sockTrack {
			socktrack.SetMaxEntries(socktrackMapMaxEntries)
		}
		maps = append(maps, socktrack)
	}

	if config.EnableLargeProgs() {
		ratelimitMap := program.MapBuilderSensor("ratelimit_map", load)
		if has.rateLimit {
			// similarly as for stacktrace, we expand the max size only if
			// needed to reduce the memory footprint when unused
			ratelimitMap.SetMaxEntries(ratelimitMapMaxEntries)
		}
		maps = append(maps, ratelimitMap)
	}

	if has.enforcer {
		maps = append(maps, enforcerMapsUser(load)...)
	}

	if option.Config.EnableCgTrackerID {
		maps = append(maps, program.MapUser(cgtracker.MapName, load))
	}

	if has.override {
		overrideTasksMap := program.MapBuilderProgram("override_tasks", load)
		overrideTasksMap.SetMaxEntries(overrideMapMaxEntries)
		maps = append(maps, overrideTasksMap)
	}

	maps = append(maps, polInfo.policyConfMap(load), polInfo.selectorStatsMap(load))
	if len(polInfo.stateIDs) != 0 {
		maps = append(maps, polInfo.policyStateMaps(load)...)
	}

	if kprobeEntry.loadArgs.retprobe {
		pinRetProg := kprobeEntry.instance.PinProg(sensors.PathJoin(kprobeEntry.funcName + "_return"))

		var loadret *program.Program

		if has.fentry {
			data := &program.TracingAttachData{
				AttachTo: kprobeEntry.funcName,
			}

			loadret = program.Builder(
				path.Join(option.Config.HubbleLib, loadProgRetName),
				kprobeEntry.funcName,
				"fexit/generic_fexit",
				pinRetProg,
				"generic_fentry").
				SetAttachData(data)

			tailCalls := program.MapBuilderProgram("fexit_calls", loadret)
			maps = append(maps, tailCalls)
		} else {
			loadret = program.Builder(
				path.Join(option.Config.HubbleLib, loadProgRetName),
				kprobeEntry.funcName,
				"kprobe/generic_retkprobe",
				pinRetProg,
				"generic_kprobe")

			tailCalls := program.MapBuilderProgram("retkprobe_calls", loadret)
			maps = append(maps, tailCalls)
		}

		loadret.SetRetProbe(true)
		loadret.SetLoaderData(kprobeEntry.tableId)
		loadret.SetPolicy(kprobeEntry.policyName)
		maps = append(maps, polInfo.policyConfMap(loadret), polInfo.selectorStatsMap(loadret))

		progs = append(progs, loadret)

		retProbe := program.MapBuilderSensor("retprobe_map", loadret)
		maps = append(maps, retProbe)

		retConfigMap := program.MapBuilderProgram("config_map", loadret)
		maps = append(maps, retConfigMap)

		filterMap := program.MapBuilderProgram("filter_map", loadret)
		maps = append(maps, filterMap)

		if state := getProgramSelector(loadret, kprobeEntry); state != nil {
			maps = append(maps, createSelectorMaps(loadret, state, len(state.SubStrings()), matchBinariesMaxEntries(state))...)
		}

		// add maps with non-default paths (pins) to the retprobe
		if has.fentry {
			maps = append(maps, getHeapMaps("fentry_", option.Config.FentryHeapSize, has.fentryHeapSize, loadret)...)
		} else {
			callHeap := program.MapBuilderSensor("process_call_heap", loadret)
			maps = append(maps, callHeap)
		}

		if config.EnableLargeProgs() {
			socktrack := program.MapBuilderSensor("socktrack_map", loadret)
			if has.sockTrack {
				socktrack.SetMaxEntries(socktrackMapMaxEntries)
			}
			maps = append(maps, socktrack)
		}

		if len(polInfo.stateIDs) != 0 {
			maps = append(maps, polInfo.policyStateMaps(loadret)...)
		}
	}

	logger.GetLogger().Info(fmt.Sprintf("Added generic kprobe sensor: %s -> %s", load.Name, load.Attach),
		"override", kprobeEntry.hasOverride)
	return progs, maps
}

func createSingleKprobeSensor(polInfo *policyInfo, ids []idtable.EntryID, has hasMaps) ([]*program.Program, []*program.Map, error) {
	var progs []*program.Program
	var maps []*program.Map

	for _, id := range ids {
		gk, err := genericKprobeTableGet(id)
		if err != nil {
			return nil, nil, err
		}
		gk.data = &genericStackTraceData{}

		// setup per kprobe map config
		has.stackTrace = gk.hasStackTrace
		has.override = gk.hasOverride
		has.selector = gk.hasSelector

		progs, maps = createKprobeSensorFromEntry(polInfo, gk, progs, maps, has)
	}

	return progs, maps, nil
}

func getMapLoad(load *program.Program, kprobeEntry *genericKprobe, index uint32) []*program.MapLoad {
	state := getProgramSelector(load, kprobeEntry)
	if state == nil {
		return []*program.MapLoad{}
	}
	return selectorsMaploads(load, state, index, kprobeEntry.tableId.ID)
}

func loadSingleKprobeSensor(id idtable.EntryID, bpfDir string, load *program.Program, maps []*program.Map,
	verbose int, fentry bool) error {
	gk, err := genericKprobeTableGet(id)
	if err != nil {
		return err
	}

	rewriteProg := make(map[string]func(prog *ebpf.ProgramSpec) error)
	if entry := gk.loadArgs.selectors.entry; entry != nil {
		if celbpf.EnabledInBPF() {
			rewriteProg["generic_kprobe_filter_arg"] = entry.CelExprFunctions().RewriteProg
		}
	}
	load.RewriteProg = rewriteProg

	load.MapLoad = append(load.MapLoad, getMapLoad(load, gk, 0)...)

	var configData bytes.Buffer
	binary.Write(&configData, binary.LittleEndian, gk.loadArgs.config)
	config := &program.MapLoad{
		Name: "config_map",
		Load: func(m *ebpf.Map, _ string) error {
			return m.Update(uint32(0), configData.Bytes()[:], ebpf.UpdateAny)
		},
	}
	load.MapLoad = append(load.MapLoad, config)

	if fentry {
		if err = program.LoadTracingProgram(bpfDir, load, maps, verbose); err == nil {
			logger.GetLogger().Info(fmt.Sprintf("Loaded generic fentry program: %s -> %s", load.Name, load.Attach))
		}
	} else {
		if err = program.LoadKprobeProgram(bpfDir, load, maps, verbose); err == nil {
			logger.GetLogger().Info(fmt.Sprintf("Loaded generic kprobe program: %s -> %s", load.Name, load.Attach))
		}
	}

	return err
}

func loadGenericKprobeSensor(bpfDir string, load *program.Program, maps []*program.Map, verbose int, fentry bool) error {
	// The shared sensor loads and pins the entry and return programs on demand.
	// Each policy later attaches its own hooks to those programs.
	if shared, ok := load.LoaderData.(*sharedMultiKprobe); ok {
		return shared.loadProgram(bpfDir, maps, verbose)
	}

	// Single kprobes load a separate program for each hook.
	if id, ok := load.LoaderData.(idtable.EntryID); ok {
		return loadSingleKprobeSensor(id, bpfDir, load, maps, verbose, fentry)
	}

	// Register the policy's maps and attach its hooks to the shared program.
	if data, ok := load.LoaderData.(*multiKprobeLoadData); ok {
		return attachMultiKprobeSensor(data, bpfDir, load, maps, verbose)
	}
	return fmt.Errorf("invalid kprobe loader data: %T (%v)",
		load.LoaderData, load.LoaderData)
}

func getUrl(url string) {
	// We fire and forget URLs, and we don't care if they hit or not.
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()
}

func dnsLookup(fqdn string) {
	// We fire and forget DNS lookups, and we don't care if they hit or not.
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			dial := net.Dialer{}
			return dial.Dial("udp", "1.1.1.1:53")
		},
	}
	res.LookupIP(context.Background(), "ip4", fqdn)
}

func handleGenericKprobe(r *tetragonapi.BPFReader) ([]observer.Event, error) {
	m := api.MsgGenericKprobe{}
	err := tetragonapi.ReadBPFStruct(r, &m)
	if err != nil {
		logger.GetLogger().Warn("Failed to read process call msg", logfields.Error, err)
		return nil, errors.New("failed to read process call msg")
	}

	gk, err := genericKprobeTableGet(idtable.EntryID{ID: int(m.FuncId)})
	if err != nil {
		logger.GetLogger().Warn(fmt.Sprintf("Failed to match id:%d", m.FuncId), logfields.Error, err)
		return nil, errors.New("failed to match id")
	}

	ret, err := handleMsgGenericKprobe(&m, gk, r)
	if gk.customHandler != nil {
		ret, err = gk.customHandler(ret, err)
	}
	return ret, err
}

func handleMsgGenericKprobe(m *api.MsgGenericKprobe, gk *genericKprobe, r *tetragonapi.BPFReader) ([]observer.Event, error) {
	var err error

	switch m.ActionId {
	case selectors.ActionTypeGetUrl, selectors.ActionTypeDnsLookup:
		actionArgEntry, err := gk.actionArgs.GetEntry(idtable.EntryID{ID: int(m.ActionArgId)})
		if err != nil {
			gk.LogAttrs(slog.LevelWarn, "GetURL/TypeDnsLookup: failed to find argument",
				slog.Any(logfields.Error, err),
				slog.Any("actionArgId", m.ActionArgId),
			)
			return nil, errors.New("failed to find argument for id")
		}
		actionArg := actionArgEntry.(*selectors.ActionArgEntry).GetArg()
		switch m.ActionId {
		case selectors.ActionTypeGetUrl:
			gk.LogAttrs(logger.LevelTrace, "Get URL Action", slog.Any("URL", actionArg))
			getUrl(actionArg)
		case selectors.ActionTypeDnsLookup:
			gk.LogAttrs(logger.LevelTrace, "DNS lookup", slog.Any("FQDN", actionArg))
			dnsLookup(actionArg)
		}
	}

	unix := &tracing.MsgGenericKprobeUnix{}
	unix.Msg = m
	unix.FuncName = gk.funcName
	unix.PolicyName = gk.policyName
	unix.Message = gk.message
	unix.Tags = gk.tags

	returnEvent := m.Common.Flags&processapi.MSG_COMMON_FLAG_RETURN != 0

	var ktimeEnter uint64
	var printers []argPrinter
	if returnEvent {
		// if this a return event, also read the ktime of the enter event
		ktimeEnter, err = tetragonapi.ReadIntegerLE[uint64](r)
		if err != nil {
			return nil, errors.New("failed to read ktimeEnter")
		}
		printers = gk.argReturnPrinters
	} else {
		ktimeEnter = m.Common.Ktime
		printers = gk.argSigPrinters
	}

	lookupStackTraces(
		m,
		gk.data,
		stackTraceDestinations{
			kernel: &unix.KernelStackTrace,
			user:   &unix.UserStackTrace,
		},
		gk.LogAttrs,
	)

	// Get argument objects for specific printers/types
	for _, a := range printers {
		arg := getArg(gk, r, a)
		// nop or unknown type (already logged)
		if arg == nil {
			continue
		}
		if a.data {
			unix.Data = append(unix.Data, arg)
		} else {
			unix.Args = append(unix.Args, arg)
		}
	}

	// Cache return value on merge and run return filters below before
	// passing up to notify hooks.

	// there are two events for this probe (entry and return)
	if gk.loadArgs.retprobe {
		var other *tracing.MsgGenericKprobeUnix
		_, unix, other = retprobeMergeEvents[*tracing.MsgGenericKprobeUnix](
			unix,
			gk.pendingEvents,
			returnEvent,
			m.RetProbeId,
			ktimeEnter,
			reportMergeError[*tracing.MsgGenericKprobeUnix])
		if unix != nil {
			unix.ReturnAction = other.Msg.ActionId
		}
	}
	if unix == nil {
		return []observer.Event{}, err
	}
	// Last layer of filtering done before Notify upper layers. This is
	// needed for filters and actions that can't be committed in kernel
	// space. For example if we simply dropped a return arg because of
	// a filter we wouldn't be able to cleanup initial event from entry.
	// Alternatively, some actions have no kernel analog, such as pause
	// pod.

	return []observer.Event{unix}, err
}

func (k *observerKprobeSensor) LoadProbe(args sensors.LoadProbeArgs) error {
	return loadGenericKprobeSensor(args.BPFDir, args.Load, args.Maps, args.Verbose, false)
}

const defaultMultiKprobeMapEntries = 65536

var cachedMultiKprobeMapCapacity = sync.OnceValues(multiKprobeMapCapacity)

func kprobeMultiEnabled(policyDisabled bool) bool {
	return !policyDisabled && !option.Config.DisableKprobeMulti && bpf.HasKprobeMulti()
}

func multiKprobeMapCapacity() (uint32, error) {
	entries := option.Config.MultiKprobeMapEntries
	if entries == 0 {
		entries = defaultMultiKprobeMapEntries
	}
	if entries < 2 || uint64(entries) > math.MaxUint32 {
		err := fmt.Errorf("%s must be between 2 and %d", option.KeyMultiKprobeMapEntries, uint64(math.MaxUint32))
		logger.GetLogger().Warn("Using single kprobes due to an invalid multi-kprobe map capacity", "entries", entries, logfields.Error, err)
		return 0, err
	}
	return uint32(entries), nil
}

// Reserve one scope per hook for the lifetime of its policy.
type multiKprobeScopeAllocator struct {
	sync.Mutex
	next uint32
	free []uint32
}

var multiKprobeScopes = multiKprobeScopeAllocator{next: 1} // Scope zero is reserved.

func (a *multiKprobeScopeAllocator) reserve(limit uint32, count uint64) ([]uint32, error) {
	a.Lock()
	defer a.Unlock()
	available := uint64(limit-a.next) + uint64(len(a.free))
	if count > available {
		return nil, fmt.Errorf("need %d scopes, %d available", count, available)
	}
	scopes := make([]uint32, count)
	for i := range scopes {
		if n := len(a.free); n != 0 {
			scopes[i] = a.free[n-1]
			a.free = a.free[:n-1]
		} else {
			scopes[i] = a.next
			a.next++
		}
	}
	return scopes, nil
}

func (a *multiKprobeScopeAllocator) release(scopes []uint32) {
	a.Lock()
	defer a.Unlock()
	a.free = append(a.free, scopes...)
}

func multiKprobeCookie(scope, index uint32) uint64 {
	return uint64(scope)<<32 | uint64(index)
}

// Keep the function visible while preserving uniqueness after sanitizing or
// truncating long symbols to fit a bpffs filename component.
func multiKprobePinName(kind, symbol string, id uint64) string {
	prefix, suffix := kind+"_", fmt.Sprintf("_%d", id)
	symbol = strings.ReplaceAll(symbol, ".", "_")
	if limit := 255 - len(prefix) - len(suffix); len(symbol) > limit {
		symbol = symbol[:limit]
	}
	return prefix + symbol + suffix
}

// These are all the 'Policy maps' as defined on top of bpf/lib/multi_kprobe.h.
// More specifically, these are the maps that are single-level maps in non-multi
// configuration and should be defined as inner maps in multi configurations where
// we have shared programs. The outer maps are indexed based on scope.
func isMultiPolicyMap(name string) bool {
	return map[string]bool{
		"config_map":                    true,
		"filter_map":                    true,
		"tg_mb_sel_opts":                true,
		"workloads_map":                 true,
		"substring_map":                 true,
		"stack_trace_map":               true,
		"policy_conf":                   true,
		"selector_stats":                true,
		"tg_state_map":                  true,
		"tg_scoped_state_map":           true,
		"retprobe_map":                  true,
		"socktrack_map":                 true,
		"ratelimit_map":                 true,
		"override_tasks":                true,
		"enforcer_data":                 true,
		"enforcer_missed_notifications": true,
	}[name]
}

// These are all the 'Selector maps' as defined on top of bpf/lib/multi_kprobe.h.
// More specifically, these are the maps that are already two-level maps in non-multi
// configuration and we need to add scope as part of the key in multi configurations where
// we have shared programs.
func isMultiSelectorMap(name string) bool {
	switch name {
	case "argfilter_maps", "addr4lpm_maps", "addr6lpm_maps", "string_prefix_maps", "string_postfix_maps", "tg_mb_paths":
		return true
	}
	return strings.HasPrefix(name, "string_maps_") && name != "string_maps_heap"
}

type sharedMultiKprobe struct {
	load     *program.Program
	maps     map[string]*program.Map
	override *ebpf.Program
	fmodret  sharedFmodretPrograms
}

type multiKprobeLoadData struct {
	entryIDs  []idtable.EntryID
	returnIDs []idtable.EntryID
	scopes    []uint32
	// Keep the reservation if pins are preserved or cleanup fails.
	retained bool
}

func (d *multiKprobeLoadData) releaseScopes() {
	if d != nil && !d.retained {
		multiKprobeScopes.release(d.scopes)
		d.scopes = nil
	}
}

func (d *multiKprobeLoadData) retainScopes() {
	d.retained = true
}

type sharedMultiKprobeSensor struct {
	sensor sensors.Sensor
	probes [2]*sharedMultiKprobe
}

var sharedMultiKprobes struct {
	sync.Mutex
	loaded *sharedMultiKprobeSensor
}

func reserveMultiKprobeScopes(policy string, kprobes []v1alpha1.KProbeSpec, valInfo []*kpValidateInfo) *multiKprobeLoadData {
	capacity, err := cachedMultiKprobeMapCapacity()
	if err != nil {
		return nil
	}

	// Count scopes for the hooks that survived validation.
	var required uint64
	for i, probe := range kprobes {
		info := valInfo[i]
		if info.ignore {
			continue
		}

		// Each resolved symbol needs one entry scope.
		hooks := uint64(len(info.calls))
		required += hooks

		// Reading a return value or copying data on return needs a return hook.
		needsReturn := probe.Return
		for _, arg := range probe.Args {
			if arg.ReturnCopy {
				needsReturn = true
				break
			}
		}
		for _, arg := range probe.Data {
			if arg.ReturnCopy {
				needsReturn = true
				break
			}
		}

		// Each symbol needs at most one return scope, even with multiple arguments.
		if needsReturn {
			required += hooks
		}
	}

	if required == 0 {
		return nil
	}

	scopes, err := multiKprobeScopes.reserve(capacity, required)
	if err != nil {
		logger.GetLogger().Warn("Using single kprobes due to insufficient shared multi-kprobe scopes",
			"policy", policy, logfields.Error, err)
		return nil
	}
	return &multiKprobeLoadData{scopes: scopes}
}

func init() {
	base.RegisterExtensionAtInit("shared multi kprobes", extendBaseWithMultiKprobes)
}

func extendBaseWithMultiKprobes(baseSensor *sensors.Sensor) (*sensors.Sensor, error) {
	// The shared kprobe.multi sensor is part of the base sensor.
	// This is loaded when the first related policy is loaded.
	// When we are ready to unload the base sensor, we first call
	// the previously defined baseSensor.PreUnloadHook (if any)
	// and then we unload the shared kprobe.multi sensor.
	// The base sensor will be unloaded when baseSensor.Unload is called.
	previousPreUnload := baseSensor.PreUnloadHook
	baseSensor.PreUnloadHook = func(unpin bool) error {
		var err error
		if previousPreUnload != nil {
			err = previousPreUnload(unpin)
		}

		sharedMultiKprobes.Lock()
		defer sharedMultiKprobes.Unlock()
		loaded := sharedMultiKprobes.loaded
		sharedMultiKprobes.loaded = nil
		if loaded != nil {
			return errors.Join(err, loaded.sensor.Unload(unpin))
		}
		return err
	}
	return baseSensor, nil
}

func getSharedMultiKprobe(bpfDir string, index int) (*sharedMultiKprobe, error) {
	sharedMultiKprobes.Lock()
	defer sharedMultiKprobes.Unlock()

	if sharedMultiKprobes.loaded == nil {
		loaded, err := loadSharedMultiKprobes(bpfDir)
		if err != nil {
			return nil, err
		}
		sharedMultiKprobes.loaded = loaded
	}
	return sharedMultiKprobes.loaded.probes[index], nil
}

func loadSharedMultiKprobes(bpfDir string) (*sharedMultiKprobeSensor, error) {
	capacity, err := cachedMultiKprobeMapCapacity()
	if err != nil {
		return nil, err
	}
	loaded := &sharedMultiKprobeSensor{
		sensor: sensors.Sensor{Name: "shared_multi_kprobes", Policy: sensors.BaseSensorName},
	}
	loadedMaps := sensors.AllMaps()
	entry, ret := config.GenericKprobeObjs(true)
	for i, obj := range []string{entry, ret} {
		name, label := "multi_kprobe", "kprobe.multi/generic_kprobe"
		if i == 1 {
			name, label = "multi_retkprobe", "kprobe.multi/generic_retkprobe"
		}

		load := program.Builder(
			path.Join(option.Config.HubbleLib, obj),
			"shared multi kprobes",
			label,
			name,
			"generic_kprobe").
			SetPolicy(sensors.BaseSensorName)

		shared := &sharedMultiKprobe{load: load, maps: make(map[string]*program.Map)}
		load.LoaderData = shared

		file, err := config.FindProgramFile(load.Name)
		if err != nil {
			return nil, err
		}

		load.Name = file
		spec, err := ebpf.LoadCollectionSpec(load.Name)
		if err != nil {
			return nil, fmt.Errorf("opening shared multi-kprobe object %q: %w", load.Name, err)
		}

		for mapName := range spec.Maps {
			isSharedOuterMap := isMultiPolicyMap(mapName) || isMultiSelectorMap(mapName)
			handoff := mapName == "fmodret_targets" || mapName == "fmodret_tasks" || mapName == "fmodret_fail"
			if !isSharedOuterMap && mapName != "multi_cel" &&
				mapName != "kprobe_calls" && mapName != "retkprobe_calls" && mapName != "process_call_heap" && !handoff {
				continue
			}

			m := program.MapBuilderProgram(mapName, load)
			if isSharedOuterMap || mapName == "multi_cel" || handoff {
				m.SetMaxEntries(int(capacity))
				if isSharedOuterMap {
					m.SetFlags(bpf.BPF_F_NO_PREALLOC)
				}
			}
			if mapName == "fmodret_tasks" {
				m.SetInnerMaxEntries(overrideMapMaxEntries)
			}
			shared.maps[mapName] = m
			loaded.sensor.Maps = append(loaded.sensor.Maps, m)
		}

		// Reuse the base sensor's pinned maps declared by this object.
		// We care only for:
		// 1. m.Type == program.MapTypeGlobal: Only maps that can be shared across sensors
		// 2. m.Prog.Policy == sensors.BaseSensorName: Only maps associated with the base sensor
		// 3. shared.maps[m.Name] == nil: We havem't assigned yet anything to this map
		// 4. spec.Maps[m.Name] != nil: This map name exists in the shared progs
		for _, m := range loadedMaps {
			if m.Type == program.MapTypeGlobal && m.Prog.Policy == sensors.BaseSensorName && shared.maps[m.Name] == nil && spec.Maps[m.Name] != nil {
				load.PinMap[m.Name] = m
			}
		}
		loaded.probes[i] = shared
		loaded.sensor.Progs = append(loaded.sensor.Progs, load)
	}
	if err := loaded.sensor.Load(bpfDir); err != nil {
		return nil, fmt.Errorf("loading shared multi-kprobe programs: %w", err)
	}
	return loaded, nil
}

func (shared *sharedMultiKprobe) loadProgram(bpfDir string, maps []*program.Map, verbose int) error {
	emptyCEL := selectors.CelExprFunctions{}
	shared.load.RewriteProg = map[string]func(*ebpf.ProgramSpec) error{"generic_kprobe_filter_arg": emptyCEL.RewriteProg}
	return program.LoadProgramOpts(bpfDir, shared.load, &program.LoadOpts{
		Maps: maps,
		Open: func(spec *ebpf.CollectionSpec) error {
			delete(spec.Programs, "generic_kprobe_cel")
			delete(spec.Programs, "generic_fmodret_override")
			if !bpf.HasOverrideHelper() || isArm() {
				delete(spec.Programs, "generic_kprobe_override")
			}
			return nil
		},
		Attach: func(coll *ebpf.Collection, _ *ebpf.CollectionSpec, prog *ebpf.Program, _ *ebpf.ProgramSpec) (unloader.Unloader, error) {
			u := unloader.ChainUnloader{unloader.ProgUnloader{Prog: prog}}
			if override := coll.Programs["generic_kprobe_override"]; override != nil {
				cloned, err := override.Clone()
				if err != nil {
					return nil, err
				}
				if err := cloned.Pin(path.Join(bpfDir, shared.load.PinPath, "prog_override")); err != nil {
					cloned.Close()
					return nil, err
				}
				shared.override = cloned
				u = append(u, unloader.ProgUnloader{Prog: cloned})
			}
			return u, nil
		},
	}, verbose)
}

// fmodretBinding matches struct fmodret_binding in bpf/lib/fmodret.h.
type fmodretBinding struct {
	Target     uint64
	Generation uint64
}

type sharedFmodretProgram struct {
	load   *program.Program
	dir    string
	target uint64
	refs   int
}

type sharedFmodretPrograms struct {
	sync.Mutex
	next       uint64
	byFunction map[string]*sharedFmodretProgram
}

var fmodretTaskMaps = [...]string{"fmodret_tasks", "fmodret_fail"}

// acquireFmodret takes a reference to the override (fmod_ret) and cleanup
// (fexit) programs for a specific symbol. The cleanup program clears any
// pending decision if another fmod_ret handler denies the call first.
// The first policy on that symbol loads the pair. The last policy to
// release its reference unloads it.
func (shared *sharedMultiKprobe) acquireFmodret(bpfDir, symbol string, verbose int) (*sharedFmodretProgram, fmodretBinding, error) {
	cache := &shared.fmodret
	cache.Lock()
	defer cache.Unlock()

	// We need to use a generation because scope IDs can be recycled.
	// Check it here if we reach the maximum value for a uint64.
	if cache.next == math.MaxUint64 {
		return nil, fmodretBinding{}, errors.New("fmod_ret generation exhausted")
	}
	cache.next++
	generation := cache.next
	if target := cache.byFunction[symbol]; target != nil {
		target.refs++
		return target, fmodretBinding{target.target, generation}, nil
	}

	file, err := config.FindProgramFile(path.Join(option.Config.HubbleLib, "bpf_shared_fmodret.o"))
	if err != nil {
		return nil, fmodretBinding{}, err
	}
	load := program.Builder(
		file,
		symbol,
		"fmod_ret/security_task_prctl",
		multiKprobePinName("fmodret", symbol, generation),
		"generic_kprobe",
	).SetPolicy(shared.load.Policy)
	load.PinPath = path.Join(shared.load.PinPath, load.PinName)
	// We assign as the target ID the generation value when this
	// pair is created.
	load.RewriteConstants["fmodret_target"] = generation
	for _, name := range []string{"fmodret_tasks", "fmodret_fail", "fmodret_targets"} {
		m := shared.maps[name]
		if m == nil || m.MapHandle == nil {
			return nil, fmodretBinding{}, fmt.Errorf("shared fmod_ret map %s is not loaded", name)
		}
		load.PinMap[name] = m
	}
	dir := path.Join(bpfDir, load.PinPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmodretBinding{}, err
	}
	err = program.LoadProgramOpts(bpfDir, load, &program.LoadOpts{
		Open: func(spec *ebpf.CollectionSpec) error {
			for _, name := range []string{"shared_fmodret_override", "shared_fmodret_cleanup"} {
				prog := spec.Programs[name]
				if prog == nil {
					return fmt.Errorf("%s program not found", name)
				}
				prog.AttachTo = symbol
			}
			return nil
		},
		Attach: func(coll *ebpf.Collection, spec *ebpf.CollectionSpec, prog *ebpf.Program, _ *ebpf.ProgramSpec) (_ unloader.Unloader, err error) {
			registered := 0
			defer func() {
				if err != nil {
					err = errors.Join(err, shared.removeFmodretTaskMaps(generation, fmodretTaskMaps[:registered]), prog.Close())
				}
			}()
			for _, name := range fmodretTaskMaps {
				outterSpec := spec.Maps[name]
				if outterSpec == nil || outterSpec.InnerMap == nil {
					return nil, fmt.Errorf("missing fmod_ret task map template for %s", name)
				}
				m, err := ebpf.NewMap(outterSpec.InnerMap)
				if err != nil {
					return nil, fmt.Errorf("creating fmod_ret map %s: %w", name, err)
				}
				defer m.Close()
				if err := shared.maps[name].MapHandle.Update(generation, m, ebpf.UpdateNoExist); err != nil {
					return nil, fmt.Errorf("registering fmod_ret map %s: %w", name, err)
				}
				registered++
			}

			// Attach cleanup first so it is in place before the override runs.
			cleanup, err := program.AttachPinnedTracingProgram(bpfDir, load, coll.Programs["shared_fmodret_cleanup"], "cleanup")
			if err != nil {
				return nil, err
			}
			defer func() {
				if err != nil {
					err = errors.Join(err, cleanup.Unload(true))
				}
			}()

			lnk, err := link.AttachTracing(link.TracingOptions{Program: prog})
			if err != nil {
				return nil, err
			}
			if err := program.LinkPin(lnk, bpfDir, load); err != nil {
				lnk.Close()
				return nil, err
			}
			load.Link = lnk
			return unloader.ChainUnloader{cleanup, unloader.ProgUnloader{Prog: prog}, unloader.LinkUnloader{Link: lnk}}, nil
		},
	}, verbose)
	if err != nil {
		if load.Prog != nil {
			err = errors.Join(err, load.Unload(true))
		}
		return nil, fmodretBinding{}, errors.Join(err, os.Remove(dir))
	}
	target := &sharedFmodretProgram{load: load, dir: dir, target: generation, refs: 1}
	if cache.byFunction == nil {
		cache.byFunction = make(map[string]*sharedFmodretProgram)
	}
	cache.byFunction[symbol] = target
	return target, fmodretBinding{target.target, generation}, nil
}

// releaseFmodret drops a reference. The last release unloads the program
// pair and removes the target's maps and pin directory.
func (shared *sharedMultiKprobe) releaseFmodret(target *sharedFmodretProgram) error {
	cache := &shared.fmodret
	cache.Lock()
	defer cache.Unlock()
	target.refs--
	if target.refs != 0 {
		return nil
	}
	delete(cache.byFunction, target.load.Attach)
	err := target.load.Unload(true)
	err = errors.Join(err, shared.removeFmodretTaskMaps(target.target, fmodretTaskMaps[:]))
	return errors.Join(err, os.Remove(target.dir))
}

// removeFmodretTaskMaps deletes the target's entries from the outer BPF maps
// listed in names. On load failure, names lists only the maps where the target
// was registered.
func (shared *sharedMultiKprobe) removeFmodretTaskMaps(target uint64, names []string) error {
	var errs error
	for _, name := range names {
		if err := shared.maps[name].MapHandle.Delete(target); err != nil {
			errs = errors.Join(errs, fmt.Errorf("unregistering fmod_ret map %s: %w", name, err))
		}
	}
	return errs
}

// These Program values provide map metadata and pin paths only. One pair of
// policy links attaches all hooks to the preloaded programs.
func createMultiKprobeHookMaps(load *program.Program, gk *genericKprobe) []*program.Map {
	index := 0
	if load.RetProbe {
		index = 1
	}

	source := program.Builder(
		load.Name,
		gk.funcName,
		load.Label,
		path.Join(load.PinName, multiKprobePinName("hook", gk.funcName, uint64(gk.tableId.ID))),
		load.Type).
		SetRetProbe(load.RetProbe).
		SetPolicy(load.Policy)

	var maps []*program.Map
	state := getProgramSelector(load, gk)
	if state != nil && gk.hasSelector {
		maps = append(maps, createSelectorMaps(source, state, len(state.SubStrings()), matchBinariesMaxEntries(state))...)
		if !load.RetProbe {
			maps = append(maps, program.MapBuilderProgram("workloads_map", source))
		}
	}
	gk.multiMaps[index] = source.PinMap
	return maps
}

// Prepare a policy's maps from the shared BPF object's map specs.
// Use the inner map spec for policy maps and local keys for selector maps,
// then apply the requested sizes and flags.
func configureMultiKprobeMap(m *program.Map) {
	m.Configure = func(spec *ebpf.MapSpec) error {
		if isMultiPolicyMap(m.Name) {
			if spec.InnerMap == nil {
				return fmt.Errorf("missing inner template for %s", m.Name)
			}
			*spec = *spec.InnerMap.Copy()
			spec.Name = m.Name
		} else if isMultiSelectorMap(m.Name) {
			if m.Name != "tg_mb_paths" {
				spec.Type = ebpf.ArrayOfMaps
			}
			spec.Key, spec.KeySize = nil, 4
		}
		if maximum, ok := m.GetMaxEntries(); ok {
			spec.MaxEntries = maximum
		}
		spec.Flags |= m.GetFlags()
		return nil
	}
}

type multiKprobeMapEntry struct {
	m   *ebpf.Map
	key any
}

type multiKprobeResources struct {
	shared  *sharedMultiKprobe
	load    *multiKprobeLoadData
	scopes  []uint32
	entries []multiKprobeMapEntry
	cel     *program.Program
	celDir  string
	fmodret []*sharedFmodretProgram
}

func (r *multiKprobeResources) Unload(unpin bool) error {
	if !unpin {
		r.load.retainScopes()
		return nil
	}
	// Map-in-map deletion waits for an RCU grace period. Overlap those waits
	// with a bounded number of workers instead of paying for each in turn.
	deleteErrors := make([]error, min(8, len(r.entries)))
	var wg sync.WaitGroup
	for worker := range deleteErrors {
		wg.Go(func() {
			for i := worker; i < len(r.entries); i += len(deleteErrors) {
				entry := r.entries[i]
				if err := entry.m.Delete(entry.key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					deleteErrors[worker] = errors.Join(deleteErrors[worker], err)
				}
			}
		})
	}
	wg.Wait()
	errs := errors.Join(deleteErrors...)
	r.entries = nil
	for _, target := range r.fmodret {
		errs = errors.Join(errs, r.shared.releaseFmodret(target))
	}
	r.fmodret = nil
	if r.cel != nil {
		errs = errors.Join(errs, r.cel.Unload(true))
		r.cel = nil
	}
	if r.celDir != "" {
		if err := os.Remove(r.celDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = errors.Join(errs, err)
		}
		r.celDir = ""
	}
	if errs != nil {
		r.load.retainScopes()
	}
	return errs
}

func (r *multiKprobeResources) update(m *ebpf.Map, key, value any) error {
	if err := m.Update(key, value, ebpf.UpdateAny); err != nil {
		return err
	}
	r.entries = append(r.entries, multiKprobeMapEntry{m, key})
	return nil
}

// Register actual policy maps and only populated selector-map references.
func (r *multiKprobeResources) publish(scope uint32, local map[string]*program.Map) error {
	for name, m := range local {
		target := r.shared.maps[name]
		if target == nil || m.MapHandle == nil {
			continue
		}
		if isMultiPolicyMap(name) {
			if err := r.update(target.MapHandle, scope, m.MapHandle); err != nil {
				return fmt.Errorf("registering %s: %w", name, err)
			}
			continue
		}
		if !isMultiSelectorMap(name) {
			continue
		}
		var key uint32
		var inner *ebpf.Map
		iter := m.MapHandle.Iterate()
		for iter.Next(&key, &inner) {
			err := r.update(target.MapHandle, multiKprobeCookie(scope, key), inner)
			inner.Close()
			if err != nil {
				return fmt.Errorf("publishing %s (capacity %d): %w", name, target.MapHandle.MaxEntries(), err)
			}
		}
		if err := iter.Err(); err != nil {
			return fmt.Errorf("iterating %s: %w", name, err)
		}
	}
	return nil
}

func (r *multiKprobeResources) loadCEL(functions *selectors.CelExprFunctions, bpfDir string, load *program.Program, verbose int) error {
	if functions == nil || len(*functions) == 0 {
		return nil
	}
	cel := program.Builder(load.Name, load.Attach, "kprobe.multi/generic_kprobe_cel", "multi_cel", load.Type).SetPolicy(load.Policy)
	cel.PinPath = path.Join(load.PinPath, "cel")
	// createDirs normally prepares program directories, but this optional
	// generated program is loaded as part of the policy's main attachment.
	if err := os.MkdirAll(path.Join(bpfDir, cel.PinPath), 0755); err != nil {
		return err
	}
	r.celDir = path.Join(bpfDir, cel.PinPath)
	cel.RewriteProg = map[string]func(*ebpf.ProgramSpec) error{"generic_kprobe_cel": functions.RewriteProg}
	r.cel = cel // also unwind failures after a program has been loaded
	maps.Copy(cel.PinMap, r.shared.load.PinMap)
	return program.LoadProgramOpts(bpfDir, cel, &program.LoadOpts{
		Open: func(spec *ebpf.CollectionSpec) error {
			for name := range spec.Programs {
				if name != "generic_kprobe_cel" {
					delete(spec.Programs, name)
				}
			}
			// Replacements are still populated from ELF initializers by the
			// collection loader. Never reinstall the shared tail calls here.
			for _, m := range spec.Maps {
				if m.Type == ebpf.ProgramArray {
					m.Contents = nil
				}
			}
			return nil
		},
		Attach: func(_ *ebpf.Collection, _ *ebpf.CollectionSpec, prog *ebpf.Program, _ *ebpf.ProgramSpec) (unloader.Unloader, error) {
			for _, scope := range r.scopes {
				if err := r.update(r.shared.maps["multi_cel"].MapHandle, scope, prog); err != nil {
					prog.Close()
					return nil, err
				}
			}
			return unloader.ProgUnloader{Prog: prog}, nil
		},
	}, verbose)
}

// Load the shared programs on demand, then populate maps and attach policy hooks.
func attachMultiKprobeSensor(loadData *multiKprobeLoadData, bpfDir string, load *program.Program, policyMaps []*program.Map, verbose int) (err error) {
	if loadData.retained {
		return errors.New("multi-kprobe scopes are still in use")
	}
	ids := loadData.entryIDs
	entryCount := len(ids)
	scopes := loadData.scopes[:entryCount]
	sharedIndex := 0
	if load.RetProbe {
		sharedIndex = 1
		ids = loadData.returnIDs
		scopes = loadData.scopes[entryCount:]
	}
	shared, err := getSharedMultiKprobe(bpfDir, sharedIndex)
	if err != nil {
		return err
	}
	resources := &multiKprobeResources{shared: shared, load: loadData, scopes: scopes}
	defer func() {
		if err != nil {
			err = errors.Join(err, resources.Unload(true))
		}
	}()
	common := make(map[string]*program.Map)
	for _, m := range policyMaps {
		if m.Type == program.MapTypePolicy {
			common[m.Name] = m
		}
	}
	maps.Copy(common, load.PinMap)
	// Policy-mode initialization runs once, before any hook is attached.
	for _, ml := range load.MapLoad {
		m := common[ml.Name]
		if m == nil {
			return fmt.Errorf("missing policy map %s", ml.Name)
		}
		if err := ml.Load(m.MapHandle, m.PinPath); err != nil {
			return err
		}
	}
	data := &program.MultiKprobeAttachData{}
	var celFunctions *selectors.CelExprFunctions
	for index, id := range ids {
		gk, getErr := genericKprobeTableGet(id)
		if getErr != nil {
			return getErr
		}
		scope := scopes[index]
		local := maps.Clone(common)
		maps.Copy(local, gk.multiMaps[sharedIndex])
		state := getProgramSelector(load, gk)
		if state != nil {
			for _, ml := range selectorsMaploads(load, state, uint32(index), gk.tableId.ID) {
				m := local[ml.Name]
				if m == nil {
					// The hook does not use this optional selector map.
					continue
				}
				if err := ml.Load(m.MapHandle, m.PinPath); err != nil {
					return fmt.Errorf("populating %s: %w", ml.Name, err)
				}
			}
			if !load.RetProbe {
				celFunctions = state.CelExprFunctions()
			}
		}
		var configData bytes.Buffer
		if err := binary.Write(&configData, binary.LittleEndian, gk.loadArgs.config); err != nil {
			return err
		}
		if err := local["config_map"].MapHandle.Update(uint32(index), configData.Bytes(), ebpf.UpdateAny); err != nil {
			return err
		}
		if err := resources.publish(scope, local); err != nil {
			return err
		}
		cookie := multiKprobeCookie(scope, uint32(index))
		data.Symbols = append(data.Symbols, gk.funcName)
		data.Cookies = append(data.Cookies, cookie)
		if gk.hasOverride && !load.RetProbe {
			if strings.HasPrefix(gk.funcName, "security_") {
				target, binding, err := shared.acquireFmodret(bpfDir, gk.funcName, verbose)
				if err != nil {
					return fmt.Errorf("loading shared fmod_ret for %s: %w", gk.funcName, err)
				}
				resources.fmodret = append(resources.fmodret, target)
				if err := resources.update(shared.maps["fmodret_targets"].MapHandle, scope, binding); err != nil {
					return err
				}
			} else {
				data.Overrides = append(data.Overrides, gk.funcName)
				data.OverrideCookies = append(data.OverrideCookies, cookie)
			}
		}
	}
	if err := resources.loadCEL(celFunctions, bpfDir, load, verbose); err != nil {
		return err
	}
	load.Override = len(data.Overrides) > 0
	load.OverrideFmodRet = false
	load.SetAttachData(data)
	loadedMaps := make(map[int]bpf.ExtendedMapInfo)
	for _, m := range policyMaps {
		if m.Type == program.MapTypeGlobal || m.MapHandle == nil {
			continue
		}
		info, err := bpf.ExtendedInfoFromMap(m.MapHandle)
		if err != nil {
			return err
		}
		if id, ok := info.ID(); ok {
			loadedMaps[int(id)] = info
		}
	}
	if err := program.AttachSharedMultiKprobe(bpfDir, load, shared.load, shared.override, resources, loadData.retainScopes); err != nil {
		return err
	}
	load.SetLoadedMapsInfo(loadedMaps)
	return nil
}
