// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/sensors/unloader"
)

// These types match bpf/lib/fmodret.h.
type fmodretAction struct {
	Scope      uint32
	Error      int32
	Generation uint64
}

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

// A tracing program has a fixed BTF target and cannot be attached twice to
// the same trampoline. Share both the program and its link across policies.
// An fexit program clears handoffs skipped by another fmod_ret handler.
// The first policy loads the pair, and the last policy removes it.
func (shared *sharedMultiKprobe) acquireFmodret(bpfDir, symbol string, verbose int) (*sharedFmodretProgram, fmodretBinding, error) {
	cache := &shared.fmodret
	cache.Lock()
	defer cache.Unlock()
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
	load := program.Builder(file, symbol, "fmod_ret/security_task_prctl",
		multiKprobePinName("fmodret", symbol, generation), "generic_kprobe").SetPolicy(shared.load.Policy)
	load.PinPath = path.Join(shared.load.PinPath, load.PinName)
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
				registrySpec := spec.Maps[name]
				if registrySpec == nil || registrySpec.InnerMap == nil {
					return nil, fmt.Errorf("missing fmod_ret task map template for %s", name)
				}
				m, err := ebpf.NewMap(registrySpec.InnerMap)
				if err != nil {
					return nil, fmt.Errorf("creating fmod_ret map %s: %w", name, err)
				}
				defer m.Close()
				if err := shared.maps[name].MapHandle.Update(generation, m, ebpf.UpdateNoExist); err != nil {
					return nil, fmt.Errorf("registering fmod_ret map %s: %w", name, err)
				}
				registered++
			}

			// Install cleanup first and detach it last. Every handoff must
			// have invocation-end cleanup throughout the pair's lifetime.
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
	// Dropping the registry entries releases this target's pending calls.
	err = errors.Join(err, shared.removeFmodretTaskMaps(target.target, fmodretTaskMaps[:]))
	return errors.Join(err, os.Remove(target.dir))
}

func (shared *sharedMultiKprobe) removeFmodretTaskMaps(target uint64, names []string) error {
	var errs error
	for _, name := range names {
		if err := shared.maps[name].MapHandle.Delete(target); err != nil {
			errs = errors.Join(errs, fmt.Errorf("unregistering fmod_ret map %s: %w", name, err))
		}
	}
	return errs
}
