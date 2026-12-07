// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package sensors

import (
	"context"
	"fmt"
	"strings"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/logger/logfields"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

type SensorStatus struct {
	Name       string
	Enabled    bool
	Collection string
}

// StartSensorManager initializes the sensorCtlHandle by spawning a sensor
// controller goroutine.
//
// The purpose of this goroutine is to serialize loading and unloading of
// sensors as requested from different goroutines (e.g., different GRPC
// clients).
func StartSensorManager(
	bpfDir string,
) (*Manager, error) {
	pfState, err := policyfilter.GetState()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize policy filter state: %w", err)
	}
	return StartSensorManagerWithPF(bpfDir, pfState)
}

func StartSensorManagerWithPF(
	bpfDir string,
	pfState policyfilter.State,
) (*Manager, error) {
	colMap := newCollectionMap()

	handler, err := newHandler(pfState, colMap, bpfDir)
	if err != nil {
		return nil, err
	}

	m := Manager{
		handler: handler,
	}
	return &m, nil
}

/*
 * Sensor operations
 */

// EnableSensor enables a sensor by name
func (h *Manager) EnableSensor(ctx context.Context, name string) error {
	op := &sensorEnable{
		ctx:  ctx,
		name: name,
	}

	return h.handler.enableSensor(op)
}

// AddSensor adds a sensor
func (h *Manager) AddSensor(ctx context.Context, name string, sensor *Sensor) error {
	op := &sensorAdd{
		ctx:    ctx,
		name:   name,
		sensor: sensor,
	}

	return h.handler.addSensor(op)
}

// DisableSensor disables a sensor by name
func (h *Manager) DisableSensor(ctx context.Context, name string) error {
	op := &sensorDisable{
		ctx:  ctx,
		name: name,
	}

	return h.handler.disableSensor(op)
}

func (h *Manager) ListSensors(ctx context.Context) (*[]SensorStatus, error) {
	op := &sensorList{
		ctx: ctx,
	}

	err := h.handler.listSensors(op)
	if err == nil {
		return op.result, nil
	}
	return nil, err
}

// ListSensorStatuses returns the sensor list in RPC format.
func (h *Manager) ListSensorStatuses(ctx context.Context) ([]*tetragon.SensorStatus, error) {
	list, err := h.ListSensors(ctx)
	if err != nil {
		return nil, err
	}
	statuses := make([]*tetragon.SensorStatus, 0, len(*list))
	for _, s := range *list {
		statuses = append(statuses, &tetragon.SensorStatus{
			Name:       s.Name,
			Enabled:    s.Enabled,
			Collection: s.Collection,
		})
	}
	return statuses, nil
}

// TracingPolicy is an interface for a tracing policy
// This is implemented by v1alpha1.types.TracingPolicy and
// config.GenericTracingConf. The former is what is the k8s API server uses,
// and the latter is used when we load files directly (e.g., via the cli).
type TracingPolicy interface {
	// TpName returns the name of the policy.
	TpName() string
	// TpSpec  returns the specification of the policy
	TpSpec() *v1alpha1.TracingPolicySpec
	// TpInfo returns a description of the policy
	TpInfo() string
}

// newTracingPolicyAdd builds the add operation for tp.
func newTracingPolicyAdd(ctx context.Context, tp tracingpolicy.TracingPolicy) (*tracingPolicyAdd, error) {
	ck, err := newCollectionKey(tp.TpName(), tp.TpNamespace(), tp.TpDomain())
	if err != nil {
		return nil, err
	}

	return &tracingPolicyAdd{
		ctx: ctx,
		ck:  ck,
		tp:  tp,
	}, nil
}

// AddTracingPolicy adds a new sensor based on a tracing policy
func (h *Manager) AddTracingPolicy(ctx context.Context, tp tracingpolicy.TracingPolicy) error {
	return h.AddTracingPolicyWithState(ctx, tp, EnabledState)
}

// AddTracingPolicyWithState adds a new sensor based on a tracing policy and
// controls its initial state. A disabled policy remains registered and can
// subsequently be enabled with EnableTracingPolicy. A skipped policy is
// tracked without creating sensors or policy filter state.
func (h *Manager) AddTracingPolicyWithState(ctx context.Context, tp tracingpolicy.TracingPolicy, state TracingPolicyState) error {
	if state != EnabledState && state != DisabledState && state != SkippedState {
		return fmt.Errorf("invalid initial tracing policy state: %v", state)
	}

	op, err := newTracingPolicyAdd(ctx, tp)
	if err != nil {
		return err
	}

	op.state = state
	return h.handler.addTracingPolicy(op)
}

// DeleteTracingPolicy deletes a new sensor based on a tracing policy
func (h *Manager) DeleteTracingPolicy(ctx context.Context, name string, namespace string, domain string) error {
	ck, err := newCollectionKey(name, namespace, domain)
	if err != nil {
		return err
	}

	op := &tracingPolicyDelete{
		ctx: ctx,
		ck:  ck,
	}

	return h.handler.deleteTracingPolicy(op)
}

func (h *Manager) EnableTracingPolicy(_ context.Context, name, namespace, domain string) error {
	ck, err := newCollectionKey(name, namespace, domain)
	if err != nil {
		return err
	}
	return h.handler.configureTracingPolicy(ck, nil, new(true))
}

func (h *Manager) DisableTracingPolicy(_ context.Context, name, namespace, domain string) error {
	ck, err := newCollectionKey(name, namespace, domain)
	if err != nil {
		return err
	}
	return h.handler.configureTracingPolicy(ck, nil, new(false))
}

func (h *Manager) ConfigureTracingPolicy(_ context.Context, conf *tetragon.ConfigureTracingPolicyRequest) error {
	ck, err := newCollectionKey(conf.GetName(), conf.GetNamespace(), conf.GetDomain())
	if err != nil {
		return err
	}
	return h.handler.configureTracingPolicy(ck, conf.Mode, conf.Enable)
}

// ListTracingPolicies returns a list of the active tracing policies
func (h *Manager) ListTracingPolicies(_ context.Context, domain string) (*tetragon.ListTracingPoliciesResponse, error) {
	ret := &tetragon.ListTracingPoliciesResponse{}
	ret.Policies = h.handler.listPolicies(domain)
	return ret, nil
}

func (h *Manager) ListDomains(_ context.Context) (*tetragon.ListDomainsResponse, error) {
	ret := &tetragon.ListDomainsResponse{}
	ret.Domains = h.handler.listDomains()
	return ret, nil
}

func (h *Manager) ListOverheads() ([]ProgOverhead, error) {
	return h.handler.listOverheads()
}

func (h *Manager) RemoveSensor(ctx context.Context, sensorName string) error {
	op := &sensorRemove{
		ctx:   ctx,
		name:  sensorName,
		unpin: true,
	}

	return h.handler.removeSensor(op)
}

func (h *Manager) RemoveAllSensors(ctx context.Context) error {
	op := &sensorRemove{
		ctx:   ctx,
		all:   true,
		unpin: !option.Config.KeepSensorsOnExit,
	}

	return h.handler.removeSensor(op)
}

func (h *Manager) LogSensorsAndProbes(ctx context.Context) {
	log := logger.GetLogger()
	sensors, err := h.ListSensors(ctx)
	if err != nil {
		log.Warn("failed to list sensors", logfields.Error, err)
	}

	names := []string{}
	for _, s := range *sensors {
		names = append(names, s.Name)
	}
	log.Info("Available sensors", "sensors", strings.Join(names, ", "))

	names = []string{}
	for n := range registeredPolicyHandlers {
		names = append(names, n)
	}
	log.Info("Registered sensors (policy-handlers)", "policy-handlers", strings.Join(names, ", "))

	names = []string{}
	for n := range registeredProbeLoad {
		names = append(names, n)
	}
	log.Info("Registered probe types", "types", strings.Join(names, ", "))
}

// ListCollections is not exposed via grpc;
// can be used internally to access the list of Collection
// (deep copied to avoid sync issues).
func (h *Manager) ListCollections(_ context.Context, policiesOnly bool) []*Collection {
	return h.handler.listCollections(policiesOnly)
}

// Manager handles dynamic sensor management, such as adding / removing sensors
// at runtime.
type Manager struct {
	// channel to communicate with the controller goroutine
	handler *handler
}

// tracingPolicyAdd adds a sensor based on a the provided tracing policy
type tracingPolicyAdd struct {
	ctx   context.Context
	ck    collectionKey
	tp    tracingpolicy.TracingPolicy
	state TracingPolicyState
}

type tracingPolicyDelete struct {
	ctx context.Context
	ck  collectionKey
}

// sensorAdd adds a sensor
type sensorAdd struct {
	ctx    context.Context
	name   string
	sensor *Sensor
}

// sensorRemove removes a sensor (for now, used only for tracing policies)
type sensorRemove struct {
	ctx   context.Context
	name  string
	all   bool
	unpin bool
}

// sensorEnable enables a sensor
type sensorEnable struct {
	ctx  context.Context
	name string
}

// sensorDisable disables a sensor
type sensorDisable struct {
	ctx  context.Context
	name string
}

// sensorList returns a list of the active sensors
type sensorList struct {
	ctx    context.Context
	result *[]SensorStatus
}
