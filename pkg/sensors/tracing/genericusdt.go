// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package tracing

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path"
	"path/filepath"

	"github.com/cilium/ebpf"

	"github.com/cilium/tetragon/pkg/tracingpolicy/feats"

	"github.com/cilium/tetragon/pkg/cgtracker"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"

	tetragonapi "github.com/cilium/tetragon/pkg/api"
	"github.com/cilium/tetragon/pkg/api/ops"
	api "github.com/cilium/tetragon/pkg/api/tracingapi"
	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/elf"
	gt "github.com/cilium/tetragon/pkg/generictypes"
	"github.com/cilium/tetragon/pkg/grpc/tracing"
	"github.com/cilium/tetragon/pkg/idtable"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/logger/logfields"
	"github.com/cilium/tetragon/pkg/observer"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/selectors"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/base"
	"github.com/cilium/tetragon/pkg/sensors/program"
)

type observerUsdtSensor struct {
	name string
}

type usdtHas struct {
	sleepableOffload bool
	sleepablePreload bool
	uprobeHeapSize   int
	rateLimit        bool
}

var (
	usdtTable idtable.Table
)

type genericUsdt struct {
	tableId idtable.EntryID
	config  *api.EventConfig
	path    string
	target  *elf.UsdtTarget
	// policyName is the name of the policy that this uprobe belongs to
	policyName string
	// message field of the Tracing Policy
	message string
	// argument data printers
	argPrinters []argPrinter
	// tags field of the Tracing Policy
	tags []string
	// selector
	selectors *selectors.KernelSelectorState
}

func (g *genericUsdt) SetID(id idtable.EntryID) {
	g.tableId = id
}

func (g *genericUsdt) LogAttrs(level slog.Level, msg string, attrs ...slog.Attr) {
	attrs = append(attrs,
		slog.Attr{Key: "policy_name", Value: slog.StringValue(g.policyName)},
		slog.Attr{Key: "path", Value: slog.StringValue(g.path)},
	)
	logger.GetLogger().LogAttrs(context.Background(), level, msg, attrs...)
}

// sectionUsdts is the section of the policy spec with the usdts, see
// RegisterPolicyHooks.
const sectionUsdts = "usdts"

func init() {
	usdt := &observerUsdtSensor{
		name: "usdt sensor",
	}
	sensors.RegisterProbeType("generic_usdt", usdt)
	observer.RegisterEventHandlerAtInit(ops.MSG_OP_GENERIC_USDT, handleGenericUsdt)
	feats.RegisterPolicyHooks(sectionUsdts, func(spec *v1alpha1.TracingPolicySpec) []feats.PolicyHook {
		return feats.HooksOf(spec.Usdts, func(us *v1alpha1.UsdtSpec) (string, []v1alpha1.KProbeSelector) {
			return fmt.Sprintf("%s %s/%s", us.Path, us.Provider, us.Name), us.Selectors
		})
	})
	feats.RegisterHookFeatureRule(sectionUsdts, feats.HookFeatureRule{
		Desc: "string argument",
		Match: func(spec any) bool {
			return anyArg(isUserStringArg, spec.(*v1alpha1.UsdtSpec).Args)
		},
		Feats: []bpf.FeatureProbe{bpf.CopyFromUserStrFeature},
	})
}

func genericUsdtTableGet(id idtable.EntryID) (*genericUsdt, error) {
	entry, err := usdtTable.GetEntry(id)
	if err != nil {
		return nil, fmt.Errorf("getting entry from usdtTable failed with: %w", err)
	}
	val, ok := entry.(*genericUsdt)
	if !ok {
		return nil, fmt.Errorf("getting entry from usdtTable failed with: got invalid type: %T (%v)", entry, entry)
	}
	return val, nil
}

type addUsdtIn struct {
	sensorPath        string
	policyName        string
	policyID          policyfilter.PolicyID
	stateIDs          map[string]selectors.StateInfo
	useMulti          bool
	selMaps           *selectors.KernelSelectorMaps
	selectorStatsBase uint32
}

func cleanupUsdtEntries(ids []idtable.EntryID) error {
	var errs error

	for _, id := range ids {
		usdtEntry, err := genericUsdtTableGet(id)
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		if err = selectors.CleanupKernelSelectorState(usdtEntry.selectors); err != nil {
			errs = errors.Join(errs, err)
		}

		_, err = usdtTable.RemoveEntry(id)
		if err != nil {
			errs = errors.Join(errs, err)
		}
	}

	return errs
}

func createGenericUsdtSensor(
	spec *v1alpha1.TracingPolicySpec,
	name string,
	polInfo *policyInfo,
) (retSensor *sensors.Sensor, retError error) {
	var (
		progs []*program.Program
		maps  []*program.Map
		ids   []idtable.EntryID
		err   error
		has   usdtHas
	)

	in := addUsdtIn{
		sensorPath: name,
		policyName: polInfo.name,
		policyID:   polInfo.policyID,
		stateIDs:   polInfo.stateIDs,
		useMulti:   !polInfo.specOpts.DisableUprobeMulti && bpf.HasUprobeMulti(),
	}
	if in.useMulti {
		in.selMaps = &selectors.KernelSelectorMaps{}
	}

	// user process_call_heap override
	has.uprobeHeapSize = polInfo.specOpts.UprobeHeapSize

	hasSetAction := false

	defer func() {
		if retError != nil {
			if cleanupErr := cleanupUsdtEntries(ids); cleanupErr != nil {
				retError = errors.Join(retError, cleanupErr)
			}
		}
	}()

	var selectorStatsBase uint32
	for _, usdt := range spec.Usdts {
		if err = validateNoReturnSelectors(usdt.Selectors, "usdts"); err != nil {
			return nil, fmt.Errorf("validate selectors: %w", err)
		}

		in.selectorStatsBase = selectorStatsBase
		selectorStatsBase += uint32(len(usdt.Selectors))

		absPath, err := filepath.Abs(usdt.Path)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve absolute path for %q: %w", usdt.Path, err)
		}
		usdt.Path = absPath

		ids, err = addUsdt(&usdt, &in, ids, &has)
		if err != nil {
			return nil, err
		}
		hasSetAction = hasSetAction || selectors.HasSet(usdt.Selectors)
		has.rateLimit = has.rateLimit || selectors.HasRateLimit(usdt.Selectors)
	}

	has.sleepableOffload = hasSetAction && config.EnableV61Progs()

	if in.useMulti {
		progs, maps, err = createMultiUsdtSensor(polInfo, ids, has)
	} else {
		progs, maps, err = createSingleUsdtSensor(polInfo, ids, has)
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

	return &sensors.Sensor{
		Name:      name,
		Progs:     progs,
		Maps:      maps,
		Policy:    polInfo.name,
		Namespace: polInfo.namespace,
		Domain:    polInfo.domain,
		DestroyHook: func() error {
			return cleanupUsdtEntries(ids)
		},
	}, nil
}

func createMultiUsdtSensor(
	polInfo *policyInfo, multiIDs []idtable.EntryID, has usdtHas,
) ([]*program.Program, []*program.Map, error) {
	var progs []*program.Program
	var maps []*program.Map
	var substringMapEntries int
	if len(multiIDs) > 0 {
		entry, err := genericUsdtTableGet(multiIDs[0])
		if err != nil {
			return nil, nil, err
		}
		substringMapEntries = len(entry.selectors.SubStrings())
	}

	loadProgName := config.GenericUsdtObjs(true)

	load := program.Builder(
		path.Join(option.Config.HubbleLib, loadProgName),
		fmt.Sprintf("uprobe_multi (%d functions)", len(multiIDs)),
		"uprobe.multi/generic_usdt",
		"multi_usdt",
		"generic_usdt").
		SetLoaderData(multiIDs).
		SetPolicy(polInfo.name)

	load.SleepableOffload = has.sleepableOffload
	load.SleepablePreload = has.sleepablePreload

	progs = append(progs, load)

	configMap := program.MapBuilderProgram("config_map", load)
	tailCalls := program.MapBuilderProgram("usdt_calls", load)
	filterMap := program.MapBuilderProgram("filter_map", load)
	workloadsMap := program.MapBuilderProgram("workloads_map", load)

	maps = append(maps, getHeapMaps("uprobe_", option.Config.UprobeHeapSize, has.uprobeHeapSize, load)...)
	maps = append(maps, configMap, tailCalls, filterMap, workloadsMap)

	filterMap.SetMaxEntries(len(multiIDs))
	configMap.SetMaxEntries(len(multiIDs))

	entryStates := make([]*selectors.KernelSelectorState, 0, len(multiIDs))
	for _, id := range multiIDs {
		entry, err := genericUsdtTableGet(id)
		if err != nil {
			return nil, nil, err
		}
		entryStates = append(entryStates, entry.selectors)
	}
	mbEntries := matchBinariesMaxEntries(entryStates...)
	maps = append(maps, createSelectorMaps(load, nil, substringMapEntries, mbEntries)...)

	ratelimitMap := program.MapBuilderSensor("ratelimit_map", load)
	if has.rateLimit {
		ratelimitMap.SetMaxEntries(ratelimitMapMaxEntries)
	}
	maps = append(maps, ratelimitMap)

	if has.sleepableOffload {
		sleepableOffloadMap := program.MapShared("write_offload", load)
		sleepableOffloadMap.SetMaxEntries(option.Config.SleepableOffloadSize)
		maps = append(maps, sleepableOffloadMap)
	}

	if has.sleepablePreload {
		sleepablePreloadMap := program.MapShared("sleepable_preload", load)
		sleepablePreloadMap.SetMaxEntries(option.Config.SleepablePreloadSize)
		maps = append(maps, sleepablePreloadMap)
	}

	if option.Config.EnableCgTrackerID {
		maps = append(maps, program.MapUser(cgtracker.MapName, load))
	}

	maps = append(maps, polInfo.policyConfMap(load), polInfo.selectorStatsMap(load))
	if len(polInfo.stateIDs) != 0 {
		maps = append(maps, polInfo.policyStateMaps(load)...)
	}

	return progs, maps, nil
}

func createSingleUsdtSensor(polInfo *policyInfo, ids []idtable.EntryID, has usdtHas) ([]*program.Program, []*program.Map, error) {
	var progs []*program.Program
	var maps []*program.Map

	for _, id := range ids {
		usdtEntry, err := genericUsdtTableGet(id)
		if err != nil {
			return nil, nil, err
		}
		progs, maps = createUsdtSensorFromEntry(polInfo, usdtEntry, progs, maps, has)
	}

	return progs, maps, nil
}

func createUsdtSensorFromEntry(polInfo *policyInfo, usdtEntry *genericUsdt,
	progs []*program.Program, maps []*program.Map, has usdtHas) ([]*program.Program, []*program.Map) {
	loadProgName := config.GenericUsdtObjs(false)

	attachData := &program.UprobeAttachData{
		Path:         usdtEntry.path,
		Address:      usdtEntry.target.IpRel,
		RefCtrOffset: usdtEntry.target.SemaOff,
	}

	load := program.Builder(
		path.Join(option.Config.HubbleLib, loadProgName),
		fmt.Sprintf("%s %s %s", usdtEntry.path, usdtEntry.target.Spec.Provider, usdtEntry.target.Spec.Name),
		"uprobe/generic_usdt",
		fmt.Sprintf("%s_%s_%d", usdtEntry.target.Spec.Provider, usdtEntry.target.Spec.Name, usdtEntry.tableId.ID),
		"generic_usdt").
		SetAttachData(attachData).
		SetLoaderData(usdtEntry).
		SetPolicy(usdtEntry.policyName)

	load.SleepableOffload = has.sleepableOffload
	load.SleepablePreload = has.sleepablePreload

	progs = append(progs, load)

	configMap := program.MapBuilderProgram("config_map", load)
	tailCalls := program.MapBuilderProgram("usdt_calls", load)
	filterMap := program.MapBuilderProgram("filter_map", load)

	maps = append(maps, configMap, tailCalls, filterMap)
	maps = append(maps, getHeapMaps("uprobe_", option.Config.UprobeHeapSize, has.uprobeHeapSize, load)...)

	maps = append(maps, createSelectorMaps(load, usdtEntry.selectors, len(usdtEntry.selectors.SubStrings()), matchBinariesMaxEntries(usdtEntry.selectors))...)

	ratelimitMap := program.MapBuilderSensor("ratelimit_map", load)
	if has.rateLimit {
		ratelimitMap.SetMaxEntries(ratelimitMapMaxEntries)
	}
	maps = append(maps, ratelimitMap)

	if has.sleepableOffload {
		sleepableOffloadMap := program.MapShared("write_offload", load)
		sleepableOffloadMap.SetMaxEntries(option.Config.SleepableOffloadSize)
		maps = append(maps, sleepableOffloadMap)
	}

	if has.sleepablePreload {
		sleepablePreloadMap := program.MapShared("sleepable_preload", load)
		sleepablePreloadMap.SetMaxEntries(option.Config.SleepablePreloadSize)
		maps = append(maps, sleepablePreloadMap)
	}

	if option.Config.EnableCgTrackerID {
		maps = append(maps, program.MapUser(cgtracker.MapName, load))
	}

	maps = append(maps, polInfo.policyConfMap(load), polInfo.selectorStatsMap(load))
	if len(polInfo.stateIDs) != 0 {
		maps = append(maps, polInfo.policyStateMaps(load)...)
	}

	return progs, maps
}

func addUsdt(spec *v1alpha1.UsdtSpec, in *addUsdtIn, ids []idtable.EntryID, has *usdtHas) (retIDs []idtable.EntryID, retErr error) {
	var state *selectors.KernelSelectorState

	defer func() {
		if retErr != nil {
			if cleanupErr := selectors.CleanupKernelSelectorState(state); cleanupErr != nil {
				retErr = errors.Join(retErr, cleanupErr)
			}
		}
	}()

	se, err := elf.OpenSafeELFFile(spec.Path)
	if err != nil {
		return ids, err
	}

	targets, err := se.UsdtTargets()
	if err != nil {
		return ids, err
	}

	tagsField, err := GetPolicyTags(spec.Tags)
	if err != nil {
		return ids, err
	}

	msgField, err := getPolicyMessage(spec.Message)
	if errors.Is(err, ErrMsgSyntaxShort) || errors.Is(err, ErrMsgSyntaxEscape) {
		return ids, err
	} else if errors.Is(err, ErrMsgSyntaxLong) {
		logger.GetLogger().Warn(fmt.Sprintf("TracingPolicy 'message' field too long, truncated to %d characters", TpMaxMessageLen),
			"policy-name", in.policyName)
	}

	if selectors.HasGetUrlOrDnsLookup(spec.Selectors) {
		return ids, fmt.Errorf("failed to configure usdt '%s/%s', GetUrl and DnsLookup actions not supported", spec.Provider, spec.Name)
	}

	if selectors.HasEnforcerAction(spec.Selectors) {
		return ids, fmt.Errorf("failed to configure usdt '%s/%s', enforcer actions are not supported", spec.Provider, spec.Name)
	}

	// Parse Filters into kernel filter logic
	state, err = selectors.InitKernelSelectorState(&selectors.KernelSelectorArgs{
		Selectors:  spec.Selectors,
		Args:       spec.Args,
		Data:       []v1alpha1.KProbeArg{},
		BinaryPath: spec.Path,
		Maps:       in.selMaps,
		StateIDs:   in.stateIDs,
	})
	if err != nil {
		return nil, err
	}

	var found bool
	var preloadArgsCounter int

	for _, target := range targets {
		if spec.Provider != target.Spec.Provider || spec.Name != target.Spec.Name {
			continue
		}

		var argPrinters []argPrinter
		config := &api.EventConfig{}
		config.PolicyID = uint32(in.policyID)
		config.SelStatsBase = in.selectorStatsBase
		found = true

		if len(spec.Args) > api.EventConfigMaxArgs {
			return ids, fmt.Errorf("failed to configure usdt '%s/%s', too many arguments (%d) allowed %d",
				spec.Provider, spec.Name, len(spec.Args), api.EventConfigMaxArgs)
		}

		// Validate argument for set action
		if ok, idx, value := selectors.HasSetArgIndexValue(spec.Selectors); ok {
			// argument index is within usdt args in spec
			if idx >= uint32(len(spec.Args)) {
				return ids, fmt.Errorf("failed to configure usdt '%s/%s', set action argument spec index %d out of bounds",
					spec.Provider, spec.Name, idx)
			}

			if value > math.MaxUint32 {
				return ids, fmt.Errorf("failed to configure usdt '%s/%s', set action argument spec value %d must be an uint32",
					spec.Provider, spec.Name, value)
			}

			// usdt spec argument points to existing usdt defined in elf note
			arg := spec.Args[idx]
			if arg.Index >= target.Spec.ArgsCnt {
				return ids, fmt.Errorf("failed to configure usdt '%s/%s', argument index %d out of bounds",
					spec.Provider, spec.Name, arg.Index)
			}

			// output argument must be 'deref' type
			tgtArg := &target.Spec.Args[arg.Index]
			if tgtArg.Type != elf.USDT_ARG_TYPE_REG_DEREF {
				return ids, fmt.Errorf("failed to configure usdt '%s/%s', set action argument is not 'deref' type: '%s'",
					spec.Provider, spec.Name, tgtArg.Str)
			}

			// output argument is only allowed to be exactly 4 bytes
			if tgtArg.Size != 4 {
				return ids, fmt.Errorf("failed to configure usdt '%s/%s', set action argument must have size of 4 bytes, current is: %d",
					spec.Provider, spec.Name, tgtArg.Size)
			}
		}

		var allBTFArgs [api.EventConfigMaxArgs][api.MaxBTFArgDepth]api.ConfigBTFArg
		var preload bool
		for cfgIdx, arg := range spec.Args {
			tgtIdx := arg.Index
			if tgtIdx >= target.Spec.ArgsCnt {
				return ids, fmt.Errorf("failed to configure usdt '%s/%s', argument index %d out of bounds",
					spec.Provider, spec.Name, tgtIdx)
			}
			tgtArg := &target.Spec.Args[tgtIdx]
			cfgArg := &config.UsdtArg[cfgIdx]

			cfgArg.ValOff = tgtArg.ValOff
			cfgArg.RegOff = uint32(tgtArg.RegOff)
			cfgArg.RegIdxOff = uint32(tgtArg.RegIdxOff)
			cfgArg.Shift = tgtArg.Shift
			cfgArg.Type = tgtArg.Type
			cfgArg.Scale = tgtArg.Scale

			argType := gt.GenericTypeFromString(arg.Type)
			if arg.Resolve != "" {
				lastBTFType, btfArg, err := resolveUserBTFArg(&arg, spec.BTFPath)
				if err != nil {
					return ids, err
				}

				allBTFArgs[cfgIdx] = btfArg
				argType = findTypeFromBTFType(&arg, lastBTFType)
			}

			if arg.MaxData {
				logger.GetLogger().Warn("maxData flag is ignored (not supported for usdts)")
			}

			if tgtArg.Signed {
				cfgArg.Signed = 1
			} else {
				cfgArg.Signed = 0
			}

			if argType == gt.GenericStringType {
				// The string arguments without resolve are validated by
				// the "string argument" hook feature rule.
				if arg.Resolve != "" && !bpf.CopyFromUserStrFeature.Fn() {
					return ids, fmt.Errorf("can't preload string for argument %d: missing kernel support for required bpf features: %s",
						cfgIdx, bpf.CopyFromUserStrFeature.Name)
				}

				preloadArgsCounter++
				preload = true
				argMValue, err := getUserMetaValue(&arg, true)
				if err != nil {
					return ids, err
				}
				config.ArgMeta[cfgIdx] = uint32(argMValue)
			}

			config.ArgType[cfgIdx] = int32(argType)

			argPrinters = append(argPrinters,
				argPrinter{index: cfgIdx, ty: argType, label: arg.Label},
			)
		}
		has.sleepablePreload = has.sleepablePreload || preload
		config.BTFArg = allBTFArgs

		usdtEntry := &genericUsdt{
			tableId:     idtable.UninitializedEntryID,
			config:      config,
			path:        spec.Path,
			target:      target,
			policyName:  in.policyName,
			argPrinters: argPrinters,
			tags:        tagsField,
			message:     msgField,
			selectors:   state,
		}

		usdtTable.AddEntry(usdtEntry)

		id := usdtEntry.tableId
		config.FuncId = uint32(id.ID)

		ids = append(ids, id)
	}

	if !found {
		return ids, fmt.Errorf("failed to configure usdt '%s/%s', not found in the binary: '%s'",
			spec.Provider, spec.Name, spec.Path)
	}

	if preloadArgsCounter > 1 {
		logger.GetLogger().Warn(fmt.Sprintf("TracingPolicy specifies multiple preload args, %q might need to be increased.", option.KeySleepablePreloadSize))
	}

	return ids, nil
}

func (k *observerUsdtSensor) LoadProbe(args sensors.LoadProbeArgs) error {
	load := args.Load
	if entry, ok := load.LoaderData.(*genericUsdt); ok {
		return loadSingleUsdtSensor(entry, args)
	}
	if ids, ok := load.LoaderData.([]idtable.EntryID); ok {
		return loadMultiUsdtSensor(ids, args)
	}
	return fmt.Errorf("invalid loadData type: expecting idtable.EntryID/[] and got: %T (%v)",
		load.LoaderData, load.LoaderData)
}

func loadSingleUsdtSensor(usdtEntry *genericUsdt, args sensors.LoadProbeArgs) error {
	load := args.Load

	// config_map data
	var configData bytes.Buffer
	binary.Write(&configData, binary.LittleEndian, usdtEntry.config)

	// filter_map data
	selBuff := usdtEntry.selectors.CopyToFixedBuffer()

	mapLoad := []*program.MapLoad{
		{
			Name: "config_map",
			Load: func(m *ebpf.Map, _ string) error {
				return m.Update(uint32(0), configData.Bytes()[:], ebpf.UpdateAny)
			},
		},
		{
			Name: "filter_map",
			Load: func(m *ebpf.Map, _ string) error {
				return m.Update(uint32(0), selBuff[:], ebpf.UpdateAny)
			},
		},
	}

	load.MapLoad = append(load.MapLoad, mapLoad...)

	load.MapLoad = append(load.MapLoad, selectorsMaploads(load, usdtEntry.selectors, 0, usdtEntry.tableId.ID)...)

	if err := program.LoadUprobeProgram(args.BPFDir, args.Load, args.Maps, args.Verbose); err != nil {
		return err
	}

	logger.GetLogger().Info(fmt.Sprintf("Loaded generic usdt sensor: %s -> %s [%s/%s]",
		args.Load.Name, usdtEntry.path, usdtEntry.target.Spec.Provider, usdtEntry.target.Spec.Name))
	return nil
}

func loadMultiUsdtSensor(ids []idtable.EntryID, args sensors.LoadProbeArgs) error {
	load := args.Load
	data := &program.MultiUprobeAttachData{}
	data.Attach = make(map[string]*program.MultiUprobeAttachSymbolsCookies)

	for index, id := range ids {
		usdtEntry, err := genericUsdtTableGet(id)
		if err != nil {
			logger.GetLogger().Warn(fmt.Sprintf("Failed to match id:%d", id), logfields.Error, err)
			return errors.New("failed to match id")
		}

		// config_map data
		var configData bytes.Buffer
		binary.Write(&configData, binary.LittleEndian, usdtEntry.config)

		// filter_map data
		selBuff := usdtEntry.selectors.CopyToFixedBuffer()

		mapLoad := []*program.MapLoad{
			{
				Name: "config_map",
				Load: func(m *ebpf.Map, _ string) error {
					return m.Update(uint32(index), configData.Bytes()[:], ebpf.UpdateAny)
				},
			},
			{
				Name: "filter_map",
				Load: func(m *ebpf.Map, _ string) error {
					return m.Update(uint32(index), selBuff[:], ebpf.UpdateAny)
				},
			},
		}
		load.MapLoad = append(load.MapLoad, mapLoad...)

		load.MapLoad = append(load.MapLoad, selectorsMaploads(load, usdtEntry.selectors, uint32(index), usdtEntry.tableId.ID)...)

		attach, ok := data.Attach[usdtEntry.path]
		if !ok {
			attach = &program.MultiUprobeAttachSymbolsCookies{}
		}

		attach.Addresses = append(attach.Addresses, usdtEntry.target.IpRel)
		attach.RefCtrOffsets = append(attach.RefCtrOffsets, usdtEntry.target.SemaOff)
		attach.Cookies = append(attach.Cookies, uint64(index))

		data.Attach[usdtEntry.path] = attach
	}

	load.SetAttachData(data)

	if err := program.LoadMultiUprobeProgram(args.BPFDir, args.Load, args.Maps, args.Verbose); err == nil {
		logger.GetLogger().Info(fmt.Sprintf("Loaded generic usdt multi sensor: %s -> %s",
			load.Name, load.Attach))
	} else {
		return err
	}

	return nil
}

func handleGenericUsdt(r *tetragonapi.BPFReader) ([]observer.Event, error) {
	m := api.MsgGenericKprobe{}
	err := tetragonapi.ReadBPFStruct(r, &m)
	if err != nil {
		logger.GetLogger().Warn("Failed to read process call msg", logfields.Error, err)
		return nil, errors.New("failed to read process call msg")
	}

	uprobeUsdt, err := genericUsdtTableGet(idtable.EntryID{ID: int(m.FuncId)})
	if err != nil {
		logger.GetLogger().Warn(fmt.Sprintf("Failed to match id:%d", m.FuncId), logfields.Error, err)
		return nil, errors.New("failed to match id")
	}

	unix := &tracing.MsgGenericUsdtUnix{}
	unix.Msg = &m
	unix.Path = uprobeUsdt.path
	unix.Provider = uprobeUsdt.target.Spec.Provider
	unix.Name = uprobeUsdt.target.Spec.Name
	unix.PolicyName = uprobeUsdt.policyName
	unix.Message = uprobeUsdt.message
	unix.Tags = uprobeUsdt.tags

	// Get argument objects for specific printers/types
	for _, a := range uprobeUsdt.argPrinters {
		arg := getArg(uprobeUsdt, r, a)
		// nop or unknown type (already logged)
		if arg == nil {
			continue
		}
		unix.Args = append(unix.Args, arg)
	}

	return []observer.Event{unix}, err
}
