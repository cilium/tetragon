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
	"path"
	"strings"

	"github.com/cilium/ebpf"
	ciliumbtf "github.com/cilium/ebpf/btf"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"

	tetragonapi "github.com/cilium/tetragon/pkg/api"
	"github.com/cilium/tetragon/pkg/api/ops"
	"github.com/cilium/tetragon/pkg/api/processapi"
	api "github.com/cilium/tetragon/pkg/api/tracingapi"
	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/btf"
	"github.com/cilium/tetragon/pkg/cgtracker"
	"github.com/cilium/tetragon/pkg/config"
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

const lsmCoreLabel = "lsm/generic_lsm_core"

type observerLsmSensor struct {
	name string
}

// sectionLsmHooks is the section of the policy spec with the lsm hooks, see
// RegisterPolicyHooks.
const sectionLsmHooks = "lsmhooks"

func init() {
	lsm := &observerLsmSensor{
		name: "lsm sensor",
	}
	sensors.RegisterProbeType("generic_lsm", lsm)
	observer.RegisterEventHandlerAtInit(ops.MSG_OP_GENERIC_LSM, handleGenericLsm)
	RegisterPolicyHooks(sectionLsmHooks, func(spec *v1alpha1.TracingPolicySpec) []PolicyHook {
		return HooksOf(spec.LsmHooks, func(lsm *v1alpha1.LsmHookSpec) (string, []v1alpha1.KProbeSelector) {
			return lsm.Hook, lsm.Selectors
		})
	})
}

var (
	// genericLsmTable is a global table that maintains information for
	// generic LSM hooks
	genericLsmTable idtable.Table
)

type genericLsm struct {
	tableId   idtable.EntryID
	config    *api.EventConfig
	hook      string
	selectors *selectors.KernelSelectorState
	// policyName is the name of the policy that this lsm hook belongs to
	policyName string
	// message field of the Tracing Policy
	message string
	// argument data printers
	argPrinters []argPrinter
	// tags field of the Tracing Policy
	tags []string
	// is IMA hash collector program needed to load
	imaProgLoad bool
	// is the ratelimit map needed
	hasRateLimit bool
	// does any selector use the Override action
	hasOverride bool
	// instance identifier to mitigate duplicate hooks at same location
	instance InstanceID
}

func (g *genericLsm) SetID(id idtable.EntryID) {
	g.tableId = id
}

func (g *genericLsm) LogAttrs(level slog.Level, msg string, attrs ...slog.Attr) {
	attrs = append(attrs,
		slog.Attr{Key: "policy_name", Value: slog.StringValue(g.policyName)},
		slog.Attr{Key: "hook", Value: slog.StringValue(g.hook)},
	)
	logger.GetLogger().LogAttrs(context.Background(), level, msg, attrs...)
}

func genericLsmTableGet(id idtable.EntryID) (*genericLsm, error) {
	entry, err := genericLsmTable.GetEntry(id)
	if err != nil {
		return nil, fmt.Errorf("getting entry from genericLsmTable failed with: %w", err)
	}
	val, ok := entry.(*genericLsm)
	if !ok {
		return nil, fmt.Errorf("getting entry from genericLsmTable failed with: got invalid type: %T (%v)", entry, entry)
	}
	return val, nil
}

func (k *observerLsmSensor) LoadProbe(args sensors.LoadProbeArgs) error {
	if id, ok := args.Load.LoaderData.(idtable.EntryID); ok {
		gl, err := genericLsmTableGet(id)
		if err != nil {
			return err
		}
		if args.Load.Label == lsmCoreLabel {
			args.Load.MapLoad = append(args.Load.MapLoad, selectorsMaploads(args.Load, gl.selectors, 0, gl.tableId.ID)...)
		}
		var configData bytes.Buffer
		binary.Write(&configData, binary.LittleEndian, gl.config)
		config := &program.MapLoad{
			Name: "config_map",
			Load: func(m *ebpf.Map, _ string) error {
				return m.Update(uint32(0), configData.Bytes()[:], ebpf.UpdateAny)
			},
		}
		args.Load.MapLoad = append(args.Load.MapLoad, config)

		if err := program.LoadLSMProgram(args.BPFDir, args.Load, args.Maps, args.Verbose); err == nil {
			logger.GetLogger().Info(fmt.Sprintf("Loaded generic LSM program: %s -> %s", args.Load.Name, args.Load.Attach))
		} else {
			return err
		}
	} else {
		return fmt.Errorf("invalid loadData type: expecting idtable.EntryID/[] and got: %T (%v)",
			args.Load.LoaderData, args.Load.LoaderData)
	}
	return nil
}

func handleGenericLsm(r *tetragonapi.BPFReader) ([]observer.Event, error) {
	m := api.MsgGenericKprobe{}
	err := tetragonapi.ReadBPFStruct(r, &m)
	if err != nil {
		logger.GetLogger().Warn("Failed to read process call msg", logfields.Error, err)
		return nil, errors.New("failed to read process call msg")
	}

	gl, err := genericLsmTableGet(idtable.EntryID{ID: int(m.FuncId)})
	if err != nil {
		logger.GetLogger().Warn(fmt.Sprintf("Failed to match id:%d", m.FuncId), logfields.Error, err)
		return nil, errors.New("failed to match id")
	}

	unix := &tracing.MsgGenericLsmUnix{}
	unix.Msg = &m
	unix.Hook = gl.hook
	unix.PolicyName = gl.policyName
	unix.Message = gl.message
	unix.Tags = gl.tags

	printers := gl.argPrinters

	// Get argument objects for specific printers/types
	for _, a := range printers {
		arg := getArg(gl, r, a)
		// nop or unknown type (already logged)
		if arg == nil {
			continue
		}
		unix.Args = append(unix.Args, arg)
	}

	// Get file hashes calculated using IMA
	if m.Common.Flags&processapi.MSG_COMMON_FLAG_IMA_HASH != 0 {
		state, err := tetragonapi.ReadIntegerLE[int8](r)
		if err != nil {
			gl.LogAttrs(slog.LevelWarn, "failed to read IMA hash state", slog.Any(logfields.Error, err))
			return nil, errors.New("failed to read IMA hash state")
		}
		if state != 2 {
			gl.LogAttrs(slog.LevelWarn, "LSM bpf program chain is violated", slog.Any(logfields.Error, err))
			return nil, errors.New("LSM bpf program chain is violated")
		}
		algo, err := tetragonapi.ReadIntegerLE[int8](r)
		if err != nil {
			gl.LogAttrs(slog.LevelWarn, "failed to read IMA hash algorithm", slog.Any(logfields.Error, err))
			return nil, errors.New("failed to read IMA hash algorithm")
		}
		unix.ImaHash.Algo = int32(algo)
		err = tetragonapi.ReadBPFStruct(r, &unix.ImaHash.Hash)
		if err != nil {
			gl.LogAttrs(slog.LevelWarn, "failed to read IMA hash value", slog.Any(logfields.Error, err))
			return nil, errors.New("failed to read IMA hash value")
		}
	}

	return []observer.Event{unix}, err
}

func isValidLsmSelectors(selectors []v1alpha1.KProbeSelector) error {
	if err := validateNoReturnSelectors(selectors, "lsm hooks"); err != nil {
		return err
	}
	for _, s := range selectors {
		if len(s.MatchActions) > 0 {
			for _, a := range s.MatchActions {
				switch strings.ToLower(a.Action) {
				case "sigkill":
				case "signal":
				case "nopost":
				case "override":
				case "updatestate":
					continue
				case "post":
					if a.KernelStackTrace || a.UserStackTrace {
						return errors.New("stacktrace actions are not supported")
					}
				default:
					return fmt.Errorf("%s action is not supported", a.Action)
				}
			}
		}
	}
	return nil
}

func validateLsmArg(j int, a *v1alpha1.KProbeArg) error {
	if a.Index >= api.MaxAccessibleArgs {
		return fmt.Errorf("args[%d]: arg type %s index %d out of bounds",
			j, a.Type, a.Index)
	}

	argType := gt.GenericTypeFromString(a.Type)
	if argType == gt.GenericInvalidType && a.Resolve == "" {
		return fmt.Errorf("args[%d]: type '%s' unsupported", j, a.Type)
	}
	return nil
}

func lsmHookBTFName(hook string) string {
	return "bpf_lsm_" + hook
}

// preValidateLsm pre-validates a single LSM hook spec by checking
// that the hook exists in BTF and that arguments and selectors are valid.
func preValidateLsm(f *v1alpha1.LsmHookSpec) error {
	if f.Hook == "" {
		return errors.New("lsm hook name is empty")
	}

	// Validate selectors
	if err := isValidLsmSelectors(f.Selectors); err != nil {
		return fmt.Errorf("invalid selectors: %w", err)
	}

	// Validate the hook exists in BTF by looking up bpf_lsm_<hook>
	btfFunc := lsmHookBTFName(f.Hook)
	spec, err := btf.NewBTF()
	if err != nil {
		return fmt.Errorf("failed to load BTF: %w", err)
	}

	var fn *ciliumbtf.Func
	if err := spec.TypeByName(btfFunc, &fn); err != nil {
		return fmt.Errorf("lsm hook %q not found in BTF (looked up %q): %w, "+
			"please check if the hook exists or if your kernel supports BTF for lsm hooks, "+
			"as an alternative, consider switching to kprobes", f.Hook, btfFunc, err)
	}

	// Validate argument indices and types
	for j, a := range f.Args {
		if err := validateLsmArg(j, &a); err != nil {
			return err
		}
	}

	return nil
}

// preValidateLsmHooks pre-validates the semantics of LSM hook specs.
// It checks that the kernel supports BPF LSM, that each hook exists in BTF,
// and that arguments and selectors are valid.
func preValidateLsmHooks(lsmHooks []v1alpha1.LsmHookSpec) error {
	for i := range lsmHooks {
		if err := preValidateLsm(&lsmHooks[i]); err != nil {
			return fmt.Errorf("error in spec.lsmHooks[%d]: %w", i, err)
		}
	}
	return nil
}

type addLsmIn struct {
	sensorPath        string
	policyName        string
	policyID          policyfilter.PolicyID
	stateIDs          map[string]selectors.StateInfo
	selMaps           *selectors.KernelSelectorMaps
	selectorStatsBase uint32
}

func addLsm(f *v1alpha1.LsmHookSpec, instance InstanceID, in *addLsmIn) (id idtable.EntryID, err error) {
	var argSigPrinters []argPrinter
	var argsBTFSet [api.MaxArgsSupported]bool
	var allBTFArgs [api.EventConfigMaxArgs][api.MaxBTFArgDepth]api.ConfigBTFArg

	errFn := func(err error) (idtable.EntryID, error) {
		return idtable.UninitializedEntryID, err
	}

	if err := isValidLsmSelectors(f.Selectors); err != nil {
		return errFn(err)
	}

	eventConfig := initEventConfig()
	eventConfig.PolicyID = uint32(in.policyID)
	eventConfig.SelStatsBase = in.selectorStatsBase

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

	// Parse Arguments
	for j, a := range f.Args {
		argType := gt.GenericTypeFromString(a.Type)

		if a.Resolve != "" && j < api.EventConfigMaxArgs {
			if !bpf.HasProgramLargeSize() {
				return errFn(errors.New("error: Resolve flag can't be used for your kernel version. Please update to version 5.4 or higher or disable Resolve flag"))
			}
			lastBTFType, btfArg, err := resolveBTFArg(lsmHookBTFName(f.Hook), &a, false)
			if err != nil {
				return errFn(fmt.Errorf("error on hook %q for index %d : %w", f.Hook, a.Index, err))
			}
			allBTFArgs[j] = btfArg
			argType = findTypeFromBTFType(&a, lastBTFType)
		}

		if err := validateLsmArg(j, &a); err != nil {
			return errFn(err)
		}

		if a.MaxData {
			if argType != gt.GenericCharBuffer {
				logger.GetLogger().Warn("maxData flag is ignored (supported for char_buf type)")
			}
			if !config.EnableLargeProgs() {
				logger.GetLogger().Warn("maxData flag is ignored (supported from large programs)")
			}
		}
		argMValue, err := getMetaValue(&a)
		if err != nil {
			return errFn(err)
		}
		// argument index is already validated by validateLsmArg above
		eventConfig.ArgType[j] = int32(argType)
		eventConfig.ArgMeta[j] = uint32(argMValue)
		eventConfig.ArgIndex[j] = int32(a.Index)

		argsBTFSet[a.Index] = true
		argP := argPrinter{index: j, ty: argType, maxData: a.MaxData, label: a.Label}
		argSigPrinters = append(argSigPrinters, argP)

		pathArgWarning(a.Index, argType, f.Selectors)
	}

	eventConfig.BTFArg = allBTFArgs
	eventConfig.ArgReturn = int32(gt.GenericUnsetType)
	eventConfig.ArgReturnCopy = int32(gt.GenericUnsetType)
	eventConfig.Syscall = 0

	// create a new entry on the table, and pass its id to BPF-side
	// so that we can do the matching at event-generation time
	lsmEntry := genericLsm{
		config:      eventConfig,
		argPrinters: argSigPrinters,
		hook:        f.Hook,
		tableId:     idtable.UninitializedEntryID,
		policyName:  in.policyName,
		message:     msgField,
		tags:        tagsField,
		imaProgLoad: false,
		instance:    instance,
	}
	lsmEntry.hasRateLimit = selectors.HasRateLimit(f.Selectors)
	lsmEntry.hasOverride = selectors.HasOverride(f.Selectors)

	for _, sel := range f.Selectors {
		for _, action := range sel.MatchActions {
			if action.ImaHash {
				lsmEntry.imaProgLoad = true
				break
			}
		}
	}

	// Parse Filters into kernel filter logic
	lsmEntry.selectors, err = selectors.InitKernelSelectorState(&selectors.KernelSelectorArgs{
		Selectors: f.Selectors,
		Args:      f.Args,
		Data:      []v1alpha1.KProbeArg{},
		Maps:      in.selMaps,
		StateIDs:  in.stateIDs,
	})
	if err != nil {
		return errFn(err)
	}

	genericLsmTable.AddEntry(&lsmEntry)
	eventConfig.FuncId = uint32(lsmEntry.tableId.ID)

	logger.GetLogger().Info("Added lsm Hook", "hook", lsmEntry.hook)

	return lsmEntry.tableId, nil
}

func createGenericLsmSensor(
	spec *v1alpha1.TracingPolicySpec,
	name string,
	polInfo *policyInfo,
) (*sensors.Sensor, error) {
	var progs []*program.Program
	var maps []*program.Map
	var ids []idtable.EntryID
	var selMaps *selectors.KernelSelectorMaps

	if !bpf.HasLSMPrograms() || !config.EnableLargeProgs() {
		return nil, errors.New("does you kernel support the bpf LSM? You can enable LSM BPF by modifying" +
			"the GRUB configuration /etc/default/grub with GRUB_CMDLINE_LINUX=\"lsm=bpf\"")
	}

	lsmHooks := spec.LsmHooks

	in := addLsmIn{
		sensorPath: name,
		policyID:   polInfo.policyID,
		policyName: polInfo.name,
		stateIDs:   polInfo.stateIDs,
		selMaps:    selMaps,
	}

	var selectorStatsBase uint32
	dups := NewDupInstance()
	for _, hook := range lsmHooks {
		if err := appendMacrosSelectors(hook.Selectors, spec.SelectorsMacros); err != nil {
			return nil, fmt.Errorf("append macros selectors: %w", err)
		}
		if err := ParseSelectorsObj(sectionLsmHooks, &hook, hook.Selectors).Validate(); err != nil {
			return nil, fmt.Errorf("validate selectors: %w", err)
		}

		in.selectorStatsBase = selectorStatsBase
		selectorStatsBase += uint32(len(hook.Selectors))

		id, err := addLsm(&hook, dups.GetID(hook.Hook), &in)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}

	for _, id := range ids {
		gl, err := genericLsmTableGet(id)
		if err != nil {
			return nil, err
		}
		progs, maps = createLsmSensorFromEntry(polInfo, gl, progs, maps)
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
			var errs error
			for _, id := range ids {
				gl, err := genericLsmTableGet(id)
				if err != nil {
					errs = errors.Join(errs, err)
					continue
				}

				if err = selectors.CleanupKernelSelectorState(gl.selectors); err != nil {
					errs = errors.Join(errs, err)
				}

				_, err = genericLsmTable.RemoveEntry(id)
				if err != nil {
					errs = errors.Join(errs, err)
				}
			}
			return errs
		},
	}, nil
}

func imaProgName(lsmEntry *genericLsm) (string, string) {
	pType := ""
	pName := ""

	switch lsmEntry.hook {
	case "bprm_check_security":
		fallthrough
	case "bprm_committed_creds":
		fallthrough
	case "bprm_committing_creds":
		fallthrough
	case "bprm_creds_for_exec":
		fallthrough
	case "bprm_creds_from_file":
		pType = "bprm"
	case "file_ioctl":
		fallthrough
	case "file_lock":
		fallthrough
	case "file_open":
		fallthrough
	case "file_post_open":
		fallthrough
	case "file_receive":
		fallthrough
	case "mmap_file":
		pType = "file"
	default:
		return "", ""
	}
	if config.EnableV61Progs() {
		pName = "bpf_generic_lsm_ima_" + pType + "_v61.o"
	} else if config.EnableV511Progs() {
		pName = "bpf_generic_lsm_ima_" + pType + "_v511.o"
	}
	return pName, pType
}

func createLsmSensorFromEntry(polInfo *policyInfo, lsmEntry *genericLsm,
	progs []*program.Program, maps []*program.Map) ([]*program.Program, []*program.Map) {
	loadProgCoreName, loadProgOutputName := config.GenericLsmObjs()
	pinName := lsmEntry.instance.PinProg(lsmEntry.hook)

	/* We need to load LSM programs in the following order:
	   1. bpf_generic_lsm_output
	   2. bpf_generic_lsm_ima_* (optional if imaHash flag for Post action is set.)
	   3. bpf_generic_lsm_core
	*/
	loadOutput := program.Builder(
		path.Join(option.Config.HubbleLib, loadProgOutputName),
		lsmEntry.hook,
		"lsm/generic_lsm_output",
		pinName+"_out",
		"generic_lsm").
		SetLoaderData(lsmEntry.tableId).
		SetPolicy(lsmEntry.policyName)
	progs = append(progs, loadOutput)

	load := program.Builder(
		path.Join(option.Config.HubbleLib, loadProgCoreName),
		lsmEntry.hook,
		lsmCoreLabel,
		pinName+"_core",
		"generic_lsm").
		SetLoaderData(lsmEntry.tableId).
		SetPolicy(lsmEntry.policyName)

	// Load ima program for hash calculating
	if lsmEntry.imaProgLoad {
		loadProgImaName, loadProgImaType := imaProgName(lsmEntry)

		if loadProgImaName != "" {
			loadIma := program.Builder(
				path.Join(option.Config.HubbleLib, loadProgImaName),
				lsmEntry.hook,
				"lsm.s/generic_lsm_ima_"+loadProgImaType,
				pinName+"_ima",
				"generic_lsm").
				SetLoaderData(lsmEntry.tableId).
				SetPolicy(lsmEntry.policyName)
			progs = append(progs, loadIma)
			imaHashMap := program.MapBuilderSensor("ima_hash_map", loadIma, load, loadOutput)
			maps = append(maps, imaHashMap)
		} else {
			logger.GetLogger().
				Warn("IMA hash calculation is not supported for this hook: " + lsmEntry.hook)
		}
	}

	progs = append(progs, load)

	configMap := program.MapBuilderProgram("config_map", load)
	maps = append(maps, configMap)

	tailCalls := program.MapBuilderProgram("lsm_calls", load)
	maps = append(maps, tailCalls)

	filterMap := program.MapBuilderProgram("filter_map", load)
	maps = append(maps, filterMap)

	workloadsMap := program.MapBuilderProgram("workloads_map", load)
	maps = append(maps, workloadsMap)

	maps = append(maps, createSelectorMaps(load, lsmEntry.selectors, len(lsmEntry.selectors.SubStrings()), matchBinariesMaxEntries(lsmEntry.selectors))...)

	ratelimitMap := program.MapBuilderProgram("ratelimit_map", load)
	if lsmEntry.hasRateLimit {
		ratelimitMap.SetMaxEntries(ratelimitMapMaxEntries)
	}
	maps = append(maps, ratelimitMap)

	maps = append(maps, getHeapMaps("lsm_", option.Config.LsmHeapSize, polInfo.specOpts.LsmHeapSize, load, loadOutput)...)

	// The core program stores the override error and the output program
	// consumes it, so both use one map. It holds one entry per task with a
	// pending override and must be sized like the kprobe one.
	overrideTasksMap := program.MapBuilderProgram("override_tasks", load, loadOutput)
	if lsmEntry.hasOverride {
		overrideTasksMap.SetMaxEntries(overrideMapMaxEntries)
	}
	maps = append(maps, overrideTasksMap)

	maps = append(maps, polInfo.policyConfMap(load), polInfo.selectorStatsMap(load))
	// The output program counts posted events in the selector stats.
	maps = append(maps, polInfo.selectorStatsMap(loadOutput))
	if len(polInfo.stateIDs) != 0 {
		maps = append(maps, polInfo.policyStateMaps(load)...)
	}

	if option.Config.EnableCgTrackerID {
		maps = append(maps, program.MapUser(cgtracker.MapName, load))
	}

	logger.GetLogger().
		Info(fmt.Sprintf("Added generic lsm sensor: %s -> %s", load.Name, load.Attach))
	return progs, maps
}
