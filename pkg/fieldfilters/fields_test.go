// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package fieldfilters

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/cilium/tetragon/api/v1/tetragon"
)

func TestEventFieldFilters(t *testing.T) {
	ev := &tetragon.GetEventsResponse{
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{
				Process: &tetragon.Process{
					Pid: wrapperspb.UInt32(1337),
					Uid: wrapperspb.UInt32(0xdeadbeef),
					StartTime: &timestamppb.Timestamp{
						Seconds: 1000,
						Nanos:   1000,
					},
					Pod: &tetragon.Pod{
						Namespace: "kube-system",
						Name:      "foobar",
						Container: &tetragon.Container{
							Id:   "testificate",
							Name: "testificate",
							Image: &tetragon.Image{
								Id:   "testificate",
								Name: "testificate",
							},
							StartTime: &timestamppb.Timestamp{
								Seconds: 1000,
								Nanos:   1000,
							},
							Pid:            wrapperspb.UInt32(1),
							MaybeExecProbe: false,
						},
						PodLabels: map[string]string{
							"test": "test",
						},
					},
				},
				Parent: &tetragon.Process{},
			},
		},
	}

	request := &tetragon.GetEventsRequest{
		AllowList: []*tetragon.Filter{},
		DenyList:  []*tetragon.Filter{},
		FieldFilters: []*tetragon.FieldFilter{
			{
				EventSet: []tetragon.EventType{},
				Fields: &fieldmaskpb.FieldMask{
					Paths: []string{
						"parent",
						"process.pid",
						"process.uid",
						"process.pod",
					},
				},
				Action: tetragon.FieldFilterAction_INCLUDE,
			},
			{
				EventSet: []tetragon.EventType{},
				Fields: &fieldmaskpb.FieldMask{
					Paths: []string{
						"process.pid",
						"process.pod.pod_labels",
						"process.pod.container.image",
						"process.pod.namespace",
					},
				},
				Action: tetragon.FieldFilterAction_EXCLUDE,
			},
		},
	}

	// Construct the filter
	filters, err := FieldFiltersFromGetEventsRequest(request)
	require.NoError(t, err)
	for _, filter := range filters {
		ev, err = filter.Filter(ev)
		require.NoError(t, err)
	}

	// These fields should all have been included and so should not be empty
	assert.NotEmpty(t, ev.GetProcessExec())
	assert.NotEmpty(t, ev.GetProcessExec().Process.Uid)
	assert.NotEmpty(t, ev.GetProcessExec().Process)
	assert.NotEmpty(t, ev.GetProcessExec().Process.Pod)
	assert.NotEmpty(t, ev.GetProcessExec().Process.Pod.Name)
	assert.NotEmpty(t, ev.GetProcessExec().Process.Pod.Container)

	// These fields should have been excluded and so should be empty
	assert.Empty(t, ev.GetProcessExec().Parent)
	assert.Empty(t, ev.GetProcessExec().Process.Pid)
	assert.Empty(t, ev.GetProcessExec().Process.Pod.PodLabels)
	assert.Empty(t, ev.GetProcessExec().Process.Pod.Container.Image)
	assert.Empty(t, ev.GetProcessExec().Process.Pod.Namespace)
}

func TestFieldFilterByEventType(t *testing.T) {
	ev := &tetragon.GetEventsResponse{
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{
				Process: &tetragon.Process{
					Pid: wrapperspb.UInt32(1337),
				},
			},
		},
	}

	filter, err := NewExcludeFieldFilter([]tetragon.EventType{tetragon.EventType_PROCESS_EXIT}, []string{"process.pid"}, false)
	require.NoError(t, err)
	ev, _ = filter.Filter(ev)

	assert.NotEmpty(t, ev.GetProcessExec().Process.Pid)

	filter, err = NewExcludeFieldFilter([]tetragon.EventType{tetragon.EventType_PROCESS_EXEC}, []string{"process.pid"}, false)
	require.NoError(t, err)
	ev, _ = filter.Filter(ev)

	assert.Empty(t, ev.GetProcessExec().Process.Pid)
}

func TestEmptyFieldFilter(t *testing.T) {
	filter, err := NewIncludeFieldFilter([]tetragon.EventType{}, []string{}, false)
	require.NoError(t, err)

	ev := &tetragon.GetEventsResponse{
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{
				Process: &tetragon.Process{
					Pid: wrapperspb.UInt32(1337),
					Uid: wrapperspb.UInt32(0xdeadbeef),
					StartTime: &timestamppb.Timestamp{
						Seconds: 1000,
						Nanos:   1000,
					},
					Pod: &tetragon.Pod{
						Namespace: "kube-system",
						Name:      "foobar",
						Container: &tetragon.Container{
							Id:   "testificate",
							Name: "testificate",
							Image: &tetragon.Image{
								Id:   "testificate",
								Name: "testificate",
							},
							StartTime: &timestamppb.Timestamp{
								Seconds: 1000,
								Nanos:   1000,
							},
							Pid:            wrapperspb.UInt32(1),
							MaybeExecProbe: false,
						},
						PodLabels: map[string]string{
							"test": "test",
						},
					},
				},
				Parent: &tetragon.Process{},
			},
		},
	}

	expected := &tetragon.GetEventsResponse{
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{
				Process: &tetragon.Process{
					Pid: wrapperspb.UInt32(1337),
					Uid: wrapperspb.UInt32(0xdeadbeef),
					StartTime: &timestamppb.Timestamp{
						Seconds: 1000,
						Nanos:   1000,
					},
					Pod: &tetragon.Pod{
						Namespace: "kube-system",
						Name:      "foobar",
						Container: &tetragon.Container{
							Id:   "testificate",
							Name: "testificate",
							Image: &tetragon.Image{
								Id:   "testificate",
								Name: "testificate",
							},
							StartTime: &timestamppb.Timestamp{
								Seconds: 1000,
								Nanos:   1000,
							},
							Pid:            wrapperspb.UInt32(1),
							MaybeExecProbe: false,
						},
						PodLabels: map[string]string{
							"test": "test",
						},
					},
				},
				Parent: &tetragon.Process{},
			},
		},
	}

	assert.True(t, proto.Equal(ev, expected), "events are equal before filter")
	ev, _ = filter.Filter(ev)
	assert.True(t, proto.Equal(ev, expected), "events are equal after filter")
}

func TestEmptyFieldFilterTopLevelInformation(t *testing.T) {
	ev := &tetragon.GetEventsResponse{
		NodeName:    "foobarqux",
		ClusterName: "foobarcluster",
		NodeLabels:  map[string]string{"zone": "a"},
		Time: &timestamppb.Timestamp{
			Seconds: 1000,
			Nanos:   1000,
		},
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{
				Process: &tetragon.Process{},
				Parent:  &tetragon.Process{},
			},
		},
	}

	filter, err := NewExcludeFieldFilter(nil, nil, false)
	require.NoError(t, err)
	ev, _ = filter.Filter(ev)
	assert.NotEmpty(t, ev.NodeName, "node name must not be empty")
	assert.NotEmpty(t, ev.ClusterName, "cluster name must not be empty")
	assert.NotEmpty(t, ev.NodeLabels, "node labels must not be empty")
	assert.NotEmpty(t, ev.Time, "timestamp must not be empty")
}

// envelopeTestEvent returns an event that has every envelope field set as well
// as a populated event subtree, so tests can assert which of them survive a
// field filter.
func envelopeTestEvent() *tetragon.GetEventsResponse {
	return &tetragon.GetEventsResponse{
		NodeName:    "foobarqux",
		ClusterName: "foobarcluster",
		NodeLabels:  map[string]string{"zone": "a"},
		Time: &timestamppb.Timestamp{
			Seconds: 1000,
			Nanos:   1000,
		},
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{
				Process: &tetragon.Process{
					Pid: wrapperspb.UInt32(1337),
					Uid: wrapperspb.UInt32(0xdeadbeef),
				},
				Parent: &tetragon.Process{},
			},
		},
	}
}

func TestExcludeEnvelopeFields(t *testing.T) {
	tests := []struct {
		exclude       string
		checkExcluded func(t *testing.T, ev *tetragon.GetEventsResponse)
	}{
		{"node_name", func(t *testing.T, ev *tetragon.GetEventsResponse) {
			assert.Empty(t, ev.NodeName, "node name must be excluded")
		}},
		{"cluster_name", func(t *testing.T, ev *tetragon.GetEventsResponse) {
			assert.Empty(t, ev.ClusterName, "cluster name must be excluded")
		}},
		{"node_labels", func(t *testing.T, ev *tetragon.GetEventsResponse) {
			assert.Empty(t, ev.NodeLabels, "node labels must be excluded")
		}},
	}

	for _, tt := range tests {
		t.Run(tt.exclude, func(t *testing.T) {
			filter, err := NewFieldFilterWithEnvelope(nil, nil, []string{tt.exclude}, tetragon.FieldFilterAction_EXCLUDE, false)
			require.NoError(t, err)

			ev, err := filter.Filter(envelopeTestEvent())
			require.NoError(t, err)

			tt.checkExcluded(t, ev)

			// Envelope fields that were not selected for exclusion are kept.
			if tt.exclude != "node_name" {
				assert.NotEmpty(t, ev.NodeName, "node name must be preserved")
			}
			if tt.exclude != "cluster_name" {
				assert.NotEmpty(t, ev.ClusterName, "cluster name must be preserved")
			}
			if tt.exclude != "node_labels" {
				assert.NotEmpty(t, ev.NodeLabels, "node labels must be preserved")
			}
			// time is never excludeable and must always be preserved.
			assert.NotEmpty(t, ev.Time, "timestamp must be preserved")

			// Excluding an envelope field must not affect the event subtree.
			assert.NotEmpty(t, ev.GetProcessExec())
			assert.NotEmpty(t, ev.GetProcessExec().Process.Pid)
			assert.NotEmpty(t, ev.GetProcessExec().Process.Uid)
			assert.NotNil(t, ev.GetProcessExec().Parent)
		})
	}
}

func TestExcludeEnvelopeFieldEventSetGating(t *testing.T) {
	// A filter scoped to a different event type must not trim the envelope.
	filter, err := NewFieldFilterWithEnvelope([]tetragon.EventType{tetragon.EventType_PROCESS_EXIT}, nil, []string{"node_labels"}, tetragon.FieldFilterAction_EXCLUDE, false)
	require.NoError(t, err)
	ev, err := filter.Filter(envelopeTestEvent())
	require.NoError(t, err)
	assert.NotEmpty(t, ev.NodeLabels, "node labels must not be excluded for a non-matching event set")

	// A matching event set trims the envelope field.
	filter, err = NewFieldFilterWithEnvelope([]tetragon.EventType{tetragon.EventType_PROCESS_EXEC}, nil, []string{"node_labels"}, tetragon.FieldFilterAction_EXCLUDE, false)
	require.NoError(t, err)
	ev, err = filter.Filter(envelopeTestEvent())
	require.NoError(t, err)
	assert.Empty(t, ev.NodeLabels, "node labels must be excluded for a matching event set")
}

func TestIncludeEnvelopeFields(t *testing.T) {
	// INCLUDE with a non-empty envelope mask keeps only the listed envelope
	// fields. Event fields are governed by the separate fields mask and are
	// untouched when it is empty.
	filter, err := NewFieldFilterWithEnvelope(nil, nil, []string{"node_name"}, tetragon.FieldFilterAction_INCLUDE, false)
	require.NoError(t, err)
	ev, err := filter.Filter(envelopeTestEvent())
	require.NoError(t, err)
	assert.NotEmpty(t, ev.NodeName, "node name must be included")
	assert.Empty(t, ev.ClusterName, "cluster name must not be included")
	assert.Empty(t, ev.NodeLabels, "node labels must not be included")
	assert.NotEmpty(t, ev.Time, "timestamp must be preserved")
	assert.NotEmpty(t, ev.GetProcessExec(), "event subtree must be preserved")
	assert.NotEmpty(t, ev.GetProcessExec().Process.Pid)

	// The two masks are independent: fields selects event fields while
	// envelope_fields selects envelope fields.
	filter, err = NewFieldFilterWithEnvelope(nil, []string{"process.pid"}, []string{"node_name"}, tetragon.FieldFilterAction_INCLUDE, false)
	require.NoError(t, err)
	ev, err = filter.Filter(envelopeTestEvent())
	require.NoError(t, err)
	assert.Equal(t, uint32(1337), ev.GetProcessExec().Process.Pid.Value)
	assert.Empty(t, ev.GetProcessExec().Process.Uid, "uid was not selected")
	assert.NotEmpty(t, ev.NodeName)
	assert.Empty(t, ev.ClusterName)
	assert.Empty(t, ev.NodeLabels)
}

func TestEnvelopeFieldsJSON(t *testing.T) {
	filters, err := ParseFieldFilterList(`{"event_set":["PROCESS_EXEC"],"envelope_fields":"node_labels,node_name","action":"EXCLUDE"}`)
	require.NoError(t, err)
	require.Len(t, filters, 1)
	require.NotNil(t, filters[0].EnvelopeFields)
	assert.Equal(t, []string{"node_labels", "node_name"}, filters[0].EnvelopeFields.Paths)

	ff, err := FieldFilterFromProto(filters[0])
	require.NoError(t, err)
	ev, err := ff.Filter(envelopeTestEvent())
	require.NoError(t, err)
	assert.Empty(t, ev.NodeName)
	assert.Empty(t, ev.NodeLabels)
	assert.NotEmpty(t, ev.ClusterName)
	assert.NotEmpty(t, ev.Time)
}

func TestEnvelopeFieldErrors(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"protected time", "time"},
		{"nested path", "node_labels.zone"},
		{"not an envelope field", "process.pid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewFieldFilterWithEnvelope(nil, nil, []string{tt.path}, tetragon.FieldFilterAction_EXCLUDE, false)
			require.Error(t, err)
		})
	}
}

func processExitTestEvent() *tetragon.GetEventsResponse {
	return &tetragon.GetEventsResponse{
		Time: &timestamppb.Timestamp{Seconds: 1},
		Event: &tetragon.GetEventsResponse_ProcessExit{
			ProcessExit: &tetragon.ProcessExit{
				Process: &tetragon.Process{Pid: wrapperspb.UInt32(1337)},
				Time:    &timestamppb.Timestamp{Seconds: 2},
			},
		},
	}
}

func TestEventFieldNamedLikeEnvelope(t *testing.T) {
	// ProcessExit has its own top-level time field. fields is relative to the
	// event body, so time must keep addressing the event field rather than the
	// envelope timestamp.
	ev := processExitTestEvent()

	exclude, err := NewExcludeFieldFilter(nil, []string{"time"}, false)
	require.NoError(t, err)

	got, err := exclude.Filter(ev)
	require.NoError(t, err)
	assert.Nil(t, got.GetProcessExit().Time, "event time must be excluded")
	assert.NotNil(t, got.Time, "envelope time must be preserved")

	include, err := NewIncludeFieldFilter(nil, []string{"process.pid", "time"}, false)
	require.NoError(t, err)
	got, err = include.Filter(ev)
	require.NoError(t, err)
	assert.Equal(t, uint32(1337), got.GetProcessExit().Process.Pid.Value)
	assert.NotNil(t, got.GetProcessExit().Time)
}

func TestEnvelopeFieldsReportedJSONForms(t *testing.T) {
	// These are the two filter forms reported on the PR: ProcessExit.time must
	// remain addressable through fields now that envelope paths live in a
	// separate mask.
	tests := []struct {
		name  string
		json  string
		check func(t *testing.T, ev *tetragon.GetEventsResponse)
	}{
		{
			name: "exclude event time",
			json: `{"event_set":["PROCESS_EXIT"],"fields":"time","action":"EXCLUDE"}`,
			check: func(t *testing.T, ev *tetragon.GetEventsResponse) {
				assert.Nil(t, ev.GetProcessExit().Time)
				assert.NotNil(t, ev.Time, "envelope time must be preserved")
			},
		},
		{
			name: "include event pid and time",
			json: `{"event_set":["PROCESS_EXIT"],"fields":"process.pid,time","action":"INCLUDE"}`,
			check: func(t *testing.T, ev *tetragon.GetEventsResponse) {
				assert.Equal(t, uint32(1337), ev.GetProcessExit().Process.Pid.Value)
				assert.NotNil(t, ev.GetProcessExit().Time)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filters, err := ParseFieldFilterList(tt.json)
			require.NoError(t, err)
			require.Len(t, filters, 1)

			ff, err := FieldFilterFromProto(filters[0])
			require.NoError(t, err)

			ev, err := ff.Filter(processExitTestEvent())
			require.NoError(t, err)
			tt.check(t, ev)
		})
	}
}

func TestFieldFilterInvertedEventSet(t *testing.T) {
	ev := &tetragon.GetEventsResponse{
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{
				Process: &tetragon.Process{},
				Parent:  &tetragon.Process{},
			},
		},
	}

	expected := &tetragon.GetEventsResponse{
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{
				Process: &tetragon.Process{},
				Parent:  &tetragon.Process{},
			},
		},
	}

	filter, err := NewExcludeFieldFilter([]tetragon.EventType{tetragon.EventType_PROCESS_EXEC}, []string{"process", "parent"}, true)
	require.NoError(t, err)
	assert.True(t, proto.Equal(ev, expected), "events are equal before filter")
	ev, _ = filter.Filter(ev)
	assert.True(t, proto.Equal(ev, expected), "events are equal after filter")

	ev = &tetragon.GetEventsResponse{
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{
				Process: &tetragon.Process{},
				Parent:  &tetragon.Process{},
			},
		},
	}

	expected = &tetragon.GetEventsResponse{
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{},
		},
	}

	filter, err = NewExcludeFieldFilter([]tetragon.EventType{tetragon.EventType_PROCESS_KPROBE}, []string{"process", "parent"}, true)
	require.NoError(t, err)
	assert.False(t, proto.Equal(ev, expected), "events are not equal before filter")
	ev, _ = filter.Filter(ev)
	assert.True(t, proto.Equal(ev, expected), "events are equal after filter")
}

func TestSlimExecEventsFieldFilterExample(t *testing.T) {
	evs := []*tetragon.GetEventsResponse{
		{
			Event: &tetragon.GetEventsResponse_ProcessExec{
				ProcessExec: &tetragon.ProcessExec{
					Process: &tetragon.Process{
						ExecId:       "foo",
						ParentExecId: "",
						Pid: &wrapperspb.UInt32Value{
							Value: 1,
						},
						Cwd:       "/",
						Binary:    "/bin/bash",
						Arguments: "-c hello.sh",
						Flags:     "procFS",
						StartTime: &timestamppb.Timestamp{
							Seconds: 1337,
							Nanos:   100,
						},
						Auid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Pod: &tetragon.Pod{
							Namespace: "foo",
							Name:      "bar",
						},
						Docker: "qux",
						Refcnt: 12,
						Cap:    &tetragon.Capabilities{},
						Ns:     &tetragon.Namespaces{},
					},
				},
			},
		},

		{
			Event: &tetragon.GetEventsResponse_ProcessExec{
				ProcessExec: &tetragon.ProcessExec{
					Process: &tetragon.Process{
						ExecId:       "bar",
						ParentExecId: "foo",
						Pid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Cwd:       "/",
						Binary:    "/bin/bash",
						Arguments: "-c hello.sh",
						Flags:     "procFS",
						StartTime: &timestamppb.Timestamp{
							Seconds: 1337,
							Nanos:   100,
						},
						Auid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Pod: &tetragon.Pod{
							Namespace: "foo",
							Name:      "bar",
						},
						Docker: "qux",
						Refcnt: 12,
						Cap:    &tetragon.Capabilities{},
						Ns:     &tetragon.Namespaces{},
					},
					Parent: &tetragon.Process{
						ExecId:       "foo",
						ParentExecId: "",
						Pid: &wrapperspb.UInt32Value{
							Value: 1,
						},
						Cwd:       "/",
						Binary:    "/bin/bash",
						Arguments: "-c hello.sh",
						Flags:     "procFS",
						StartTime: &timestamppb.Timestamp{
							Seconds: 1337,
							Nanos:   100,
						},
						Auid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Pod: &tetragon.Pod{
							Namespace: "foo",
							Name:      "bar",
						},
						Docker: "qux",
						Refcnt: 12,
						Cap:    &tetragon.Capabilities{},
						Ns:     &tetragon.Namespaces{},
					},
				},
			},
		},

		{
			Event: &tetragon.GetEventsResponse_ProcessKprobe{
				ProcessKprobe: &tetragon.ProcessKprobe{
					Process: &tetragon.Process{
						ExecId:       "bar",
						ParentExecId: "foo",
						Pid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Cwd:       "/",
						Binary:    "/bin/bash",
						Arguments: "-c hello.sh",
						Flags:     "procFS",
						StartTime: &timestamppb.Timestamp{
							Seconds: 1337,
							Nanos:   100,
						},
						Auid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Pod: &tetragon.Pod{
							Namespace: "foo",
							Name:      "bar",
						},
						Docker: "qux",
						Refcnt: 12,
						Cap:    &tetragon.Capabilities{},
						Ns:     &tetragon.Namespaces{},
					},
					Parent: &tetragon.Process{
						ExecId:       "foo",
						ParentExecId: "",
						Pid: &wrapperspb.UInt32Value{
							Value: 1,
						},
						Cwd:       "/",
						Binary:    "/bin/bash",
						Arguments: "-c hello.sh",
						Flags:     "procFS",
						StartTime: &timestamppb.Timestamp{
							Seconds: 1337,
							Nanos:   100,
						},
						Auid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Pod: &tetragon.Pod{
							Namespace: "foo",
							Name:      "bar",
						},
						Docker: "qux",
						Refcnt: 12,
						Cap:    &tetragon.Capabilities{},
						Ns:     &tetragon.Namespaces{},
					},
					FunctionName: "baz",
				},
			},
		},

		{
			Event: &tetragon.GetEventsResponse_ProcessExit{
				ProcessExit: &tetragon.ProcessExit{
					Process: &tetragon.Process{
						ExecId:       "bar",
						ParentExecId: "foo",
						Pid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Cwd:       "/",
						Binary:    "/bin/bash",
						Arguments: "-c hello.sh",
						Flags:     "procFS",
						StartTime: &timestamppb.Timestamp{
							Seconds: 1337,
							Nanos:   100,
						},
						Auid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Pod: &tetragon.Pod{
							Namespace: "foo",
							Name:      "bar",
						},
						Docker: "qux",
						Refcnt: 12,
						Cap:    &tetragon.Capabilities{},
						Ns:     &tetragon.Namespaces{},
					},
					Parent: &tetragon.Process{
						ExecId:       "foo",
						ParentExecId: "",
						Pid: &wrapperspb.UInt32Value{
							Value: 1,
						},
						Cwd:       "/",
						Binary:    "/bin/bash",
						Arguments: "-c hello.sh",
						Flags:     "procFS",
						StartTime: &timestamppb.Timestamp{
							Seconds: 1337,
							Nanos:   100,
						},
						Auid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Pod: &tetragon.Pod{
							Namespace: "foo",
							Name:      "bar",
						},
						Docker: "qux",
						Refcnt: 12,
						Cap:    &tetragon.Capabilities{},
						Ns:     &tetragon.Namespaces{},
					},
				},
			},
		},
	}

	expected := []*tetragon.GetEventsResponse{
		{
			Event: &tetragon.GetEventsResponse_ProcessExec{
				ProcessExec: &tetragon.ProcessExec{
					Process: &tetragon.Process{
						ExecId:       "foo",
						ParentExecId: "",
						Pid: &wrapperspb.UInt32Value{
							Value: 1,
						},
						Cwd:       "/",
						Binary:    "/bin/bash",
						Arguments: "-c hello.sh",
						Flags:     "procFS",
						StartTime: &timestamppb.Timestamp{
							Seconds: 1337,
							Nanos:   100,
						},
						Auid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Pod: &tetragon.Pod{
							Namespace: "foo",
							Name:      "bar",
						},
						Docker: "qux",
						Refcnt: 12,
						Cap:    &tetragon.Capabilities{},
						Ns:     &tetragon.Namespaces{},
					},
				},
			},
		},

		{
			Event: &tetragon.GetEventsResponse_ProcessExec{
				ProcessExec: &tetragon.ProcessExec{
					Process: &tetragon.Process{
						ExecId:       "bar",
						ParentExecId: "foo",
						Pid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Cwd:       "/",
						Binary:    "/bin/bash",
						Arguments: "-c hello.sh",
						Flags:     "procFS",
						StartTime: &timestamppb.Timestamp{
							Seconds: 1337,
							Nanos:   100,
						},
						Auid: &wrapperspb.UInt32Value{
							Value: 2,
						},
						Pod: &tetragon.Pod{
							Namespace: "foo",
							Name:      "bar",
						},
						Docker: "qux",
						Refcnt: 12,
						Cap:    &tetragon.Capabilities{},
						Ns:     &tetragon.Namespaces{},
					},
				},
			},
		},

		{
			Event: &tetragon.GetEventsResponse_ProcessKprobe{
				ProcessKprobe: &tetragon.ProcessKprobe{
					Process: &tetragon.Process{
						ExecId:       "bar",
						ParentExecId: "foo",
					},
					FunctionName: "baz",
				},
			},
		},

		{
			Event: &tetragon.GetEventsResponse_ProcessExit{
				ProcessExit: &tetragon.ProcessExit{
					Process: &tetragon.Process{
						ExecId:       "bar",
						ParentExecId: "foo",
					},
				},
			},
		},
	}

	ff1, err := NewExcludeFieldFilter([]tetragon.EventType{}, []string{"parent"}, false)
	require.NoError(t, err)
	ff2, err := NewExcludeFieldFilter([]tetragon.EventType{tetragon.EventType_PROCESS_EXEC}, []string{
		"process.pid",
		"process.uid",
		"process.cwd",
		"process.binary",
		"process.arguments",
		"process.flags",
		"process.start_time",
		"process.auid",
		"process.pod",
		"process.docker",
		"process.refcnt",
		"process.cap",
		"process.ns",
	}, true)
	require.NoError(t, err)

	filters := []*FieldFilter{ff1, ff2}

	for _, filter := range filters {
		for i, ev := range evs {
			ev, _ = filter.Filter(ev)
			evs[i] = ev
		}
	}
	for i := range evs {
		if !assert.True(t, proto.Equal(evs[i], expected[i]), "event %d should be equal after filter", i) {
			fmt.Println("expected: ", expected[i])
			fmt.Println("actual: ", evs[i])
		}
	}
}
