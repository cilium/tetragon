// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package sensors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"

	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/sensors/program"
)

const upatchType = "upatch"

type upatchLoader struct{}

func (upatchLoader) LoadProbe(args LoadProbeArgs) error {
	var attach program.AttachFunc
	section := strings.TrimPrefix(args.Load.Label, "?")
	switch {
	case strings.HasPrefix(section, "kprobe/"), strings.HasPrefix(section, "kretprobe/"):
		attach = program.KprobeAttach(args.Load, args.BPFDir)
	case strings.HasPrefix(section, "lsm/"):
		attach = program.LSMAttach(args.Load, args.BPFDir)
	default:
		attach = program.TracingAttach(args.Load, args.BPFDir)
	}
	opts := &program.LoadOpts{Attach: attach, Maps: args.Maps}
	return program.LoadProgramSpec(args.BPFDir, args.Load, args.CollectionSpec, opts, args.Verbose)
}

func init() {
	RegisterProbeType(upatchType, upatchLoader{})
}

// NewUpatchSensorFromELF parses an ELF object and builds an unloaded sensor.
func NewUpatchSensorFromELF(name string, elf io.ReaderAt) (*Sensor, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(elf)
	if err != nil {
		return nil, fmt.Errorf("read upatch ELF: %w", err)
	}
	return NewUpatchSensor(name, spec)
}

// NewUpatchSensor builds a sensor from an in-memory BPF collection spec.
// The sensor retains the spec, which must remain unmodified.
func NewUpatchSensor(name string, spec *ebpf.CollectionSpec) (*Sensor, error) {
	if len(spec.Programs) == 0 {
		return nil, fmt.Errorf("upatch ELF has no programs")
	}
	sensor := &Sensor{Name: name, collectionSpec: spec}
	sections := make(map[string]bool)
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		p := spec.Programs[name]
		section := strings.TrimPrefix(p.SectionName, "?")
		retProbe := strings.HasPrefix(section, "kretprobe/")
		switch {
		case p.Type == ebpf.Tracing &&
			(p.AttachType == ebpf.AttachTraceFEntry || p.AttachType == ebpf.AttachTraceFExit):
		case p.Type == ebpf.Kprobe && p.AttachTo != "" &&
			(strings.HasPrefix(section, "kprobe/") || retProbe):
		case p.Type == ebpf.LSM && p.AttachType == ebpf.AttachLSMMac && p.AttachTo != "" &&
			strings.HasPrefix(section, "lsm/"):
		default:
			return nil, fmt.Errorf("unsupported upatch program %q in section %q", name, p.SectionName)
		}
		if sections[p.SectionName] {
			return nil, fmt.Errorf("multiple upatch programs in section %q", p.SectionName)
		}
		sections[p.SectionName] = true
		pinName := fmt.Sprintf("prog-%d", len(sensor.Progs))
		load := program.Builder(sensor.Name, p.AttachTo, p.SectionName, pinName, upatchType).SetRetProbe(retProbe)
		sensor.Progs = append(sensor.Progs, load)
	}
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		// Let cilium/ebpf create and initialize ELF data maps. Replacements
		// bypass initialization and can differ in kernel-dependent flags.
		if name == ".bss" || strings.HasPrefix(name, ".data") || strings.HasPrefix(name, ".rodata") {
			continue
		}
		m := program.MapBuilderSensor(name, sensor.Progs...)
		m.PinName = fmt.Sprintf("map-%d", len(sensor.Maps))
		sensor.Maps = append(sensor.Maps, m)
	}
	return sensor, nil
}

// AddUpatch registers and enables a sensor built from a BPF ELF payload.
func (m *Manager) AddUpatch(ctx context.Context, name string, elf []byte) error {
	sensor, err := NewUpatchSensorFromELF("upatch-"+name, bytes.NewReader(elf))
	if err != nil {
		return fmt.Errorf("create upatch sensor: %w", err)
	}
	if err := m.AddSensor(ctx, sensor.Name, sensor); err != nil {
		return fmt.Errorf("register upatch sensor: %w", err)
	}
	if err := m.EnableSensor(ctx, sensor.Name); err != nil {
		return errors.Join(fmt.Errorf("load upatch sensor: %w", err),
			m.RemoveSensor(context.WithoutCancel(ctx), sensor.Name))
	}
	logger.GetLogger().Info("Loaded upatch sensor", "sensor.name", sensor.Name, "upatch.name", name)
	return nil
}
