// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package fieldfilters

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	fieldmask_utils "github.com/mennanov/fieldmask-utils"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/cilium/tetragon/api/v1/tetragon"
)

func ParseFieldFilterList(filters string) ([]*tetragon.FieldFilter, error) {
	if filters == "" {
		return nil, nil
	}
	// protobuf does not support paths with _ in them to be defined in JSON representation
	// of FieldMasks. This is a problem for us because our canonical representation of
	// fields is in snake_case and we don't want to create confusion. So we can use a JSON
	// marshalling hack to convert the field names to their camelCase representation
	// before unmarshalling here.
	filters, err := fixupFieldFilterString(filters)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(filters))
	var results []*tetragon.FieldFilter
	for {
		var result tetragon.FieldFilter
		if err := dec.Decode(&result); err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		results = append(results, &result)
	}
	return results, nil
}

// Converts a string to camel case.
func fixupSnakeCaseString(s string, upper bool) string {
	var builder strings.Builder

	for i, r := range s {
		if s[i] == '_' {
			continue
		}
		if i == 0 && upper {
			r = unicode.ToUpper(r)
		}
		if i != 0 && s[i-1] == '_' {
			r = unicode.ToUpper(r)
		}
		builder.WriteRune(r)
	}

	return builder.String()
}

// Fixes up a field filter's string representation so that protobuf can unmarshal it from
// JSON.
func fixupFieldFilterString(s string) (string, error) {
	builder := &strings.Builder{}
	dec := json.NewDecoder(strings.NewReader(s))
	enc := json.NewEncoder(builder)

	for {
		var dat map[string]any
		err := dec.Decode(&dat)
		if err != nil {
			if err == io.EOF {
				break
			}
			return "", err
		}

		// Both masks use snake_case in their canonical representation, but
		// protobuf expects the camelCase spelling in its JSON representation.
		for _, key := range []string{"fields", "envelope_fields"} {
			if value, ok := dat[key].(string); ok {
				dat[key] = fixupSnakeCaseString(value, false)
			}
		}
		if err := enc.Encode(&dat); err != nil {
			return "", err
		}
	}

	return builder.String(), nil
}

// eventOneof is the GetEventsResponse oneof that carries the event body.
var eventOneof = (&tetragon.GetEventsResponse{}).ProtoReflect().Descriptor().Oneofs().ByName("event")

// isEventField reports whether fd belongs to the event oneof. Comparing the
// oneof descriptor instead of just checking for a nil oneof matters for
// proto3 optional fields: they are placed in synthetic oneofs and must not be
// mistaken for event fields.
func isEventField(fd protoreflect.FieldDescriptor) bool {
	oneof := fd.ContainingOneof()
	return oneof != nil && oneof.FullName() == eventOneof.FullName()
}

// envelopeFieldNames is the set of top-level GetEventsResponse fields that are
// defined outside the event oneof (e.g. node_name, time, cluster_name,
// node_labels). These fields are populated by the agent for every event and
// the same event object is shared by all listeners, so they can only be
// filtered per-listener in Filter instead of at injection time.
//
// The set is derived from the protobuf descriptor so that the validation of
// the envelope_fields mask follows the API: a newly added envelope field is
// rejected explicitly (unless allowlisted below) instead of being silently
// ignored. Names are normalized the same way as the fieldmask-utils naming
// function used in NewFieldFilter.
var envelopeFieldNames = func() map[string]struct{} {
	names := make(map[string]struct{})
	fields := (&tetragon.GetEventsResponse{}).ProtoReflect().Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		if !isEventField(fd) {
			names[fixupSnakeCaseString(string(fd.Name()), true)] = struct{}{}
		}
	}
	return names
}()

// filterableEnvelopeFields is the allowlist of envelope fields that a field
// filter may select through the envelope_fields mask.
//
// "time" is deliberately absent: exporters derive timestamp metrics from it,
// so filtering it would corrupt those metrics. Any other envelope field that
// is not allowlisted is rejected at construction time rather than silently
// ignored.
var filterableEnvelopeFields = map[string]struct{}{
	"ClusterName": {},
	"NodeLabels":  {},
	"NodeName":    {},
}

// parseEnvelopeFieldPaths validates and normalizes an envelope_fields mask.
// Only whole, allowlisted envelope fields are accepted: envelope fields are
// copied as whole values, so sub-field paths cannot be expressed, and time is
// protected for timestamp metrics.
func parseEnvelopeFieldPaths(paths []string) (map[string]struct{}, error) {
	if len(paths) == 0 {
		return nil, nil
	}

	selected := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		segments := strings.Split(path, ".")
		name := fixupSnakeCaseString(segments[0], true)
		if _, ok := envelopeFieldNames[name]; !ok {
			return nil, fmt.Errorf("field %q is not an envelope field", path)
		}
		if len(segments) > 1 {
			return nil, fmt.Errorf("field filter path %q targets a sub-field of envelope field %q: only whole envelope fields can be filtered", path, segments[0])
		}
		if _, ok := filterableEnvelopeFields[name]; !ok {
			return nil, fmt.Errorf("envelope field %q cannot be filtered: only node_name, cluster_name and node_labels can be filtered", segments[0])
		}
		selected[name] = struct{}{}
	}
	return selected, nil
}

// FieldFilter is a helper for filtering fields in events
type FieldFilter struct {
	eventSet       []tetragon.EventType
	fields         fieldmask_utils.FieldFilter
	invertEventSet bool
	// envelopeFields holds normalized envelope field names selected through
	// the envelope_fields mask. A nil map means that envelope fields are not
	// filtered.
	envelopeFields map[string]struct{}
	// envelopeInclude reports whether envelopeFields selects the listed
	// fields (INCLUDE) or removes them (EXCLUDE).
	envelopeInclude bool
}

// NewFieldFilter constructs a new FieldFilter from a set of event fields.
func NewFieldFilter(eventSet []tetragon.EventType, fields []string, action tetragon.FieldFilterAction, invertEventSet bool) (*FieldFilter, error) {
	return NewFieldFilterWithEnvelope(eventSet, fields, nil, action, invertEventSet)
}

// NewFieldFilterWithEnvelope constructs a new FieldFilter from an event field
// mask and a separate envelope field mask.
func NewFieldFilterWithEnvelope(eventSet []tetragon.EventType, fields, envelopeFields []string, action tetragon.FieldFilterAction, invertEventSet bool) (*FieldFilter, error) {
	var filter fieldmask_utils.FieldFilter
	var err error
	switch action {
	case tetragon.FieldFilterAction_INCLUDE:
		filter, err = fieldmask_utils.MaskFromPaths(fields, func(s string) string {
			return fixupSnakeCaseString(s, true)
		})
	case tetragon.FieldFilterAction_EXCLUDE:
		filter, err = fieldmask_utils.MaskInverseFromPaths(fields, func(s string) string {
			return fixupSnakeCaseString(s, true)
		})
	default:
		return nil, fmt.Errorf("invalid fieldfilter action: %v", action)
	}
	if err != nil {
		return nil, err
	}

	selected, err := parseEnvelopeFieldPaths(envelopeFields)
	if err != nil {
		return nil, err
	}

	return &FieldFilter{
		eventSet:        eventSet,
		fields:          filter,
		invertEventSet:  invertEventSet,
		envelopeFields:  selected,
		envelopeInclude: action == tetragon.FieldFilterAction_INCLUDE,
	}, nil
}

// NewIncludeFieldFilter constructs a new inclusion FieldFilter from a set of fields.
func NewIncludeFieldFilter(eventSet []tetragon.EventType, fields []string, invertEventSet bool) (*FieldFilter, error) {
	return NewFieldFilter(eventSet, fields, tetragon.FieldFilterAction_INCLUDE, invertEventSet)
}

// NewExcludeFieldFilter constructs a new exclusion FieldFilter from a set of fields.
func NewExcludeFieldFilter(eventSet []tetragon.EventType, fields []string, invertEventSet bool) (*FieldFilter, error) {
	return NewFieldFilter(eventSet, fields, tetragon.FieldFilterAction_EXCLUDE, invertEventSet)
}

// FieldFilterFromProto constructs a new FieldFilter from a Tetragon API field filter.
func FieldFilterFromProto(filter *tetragon.FieldFilter) (*FieldFilter, error) {
	var fields []string

	if filter.Fields != nil {
		fields = filter.Fields.Paths
	}

	var envelopeFields []string
	if filter.EnvelopeFields != nil {
		envelopeFields = filter.EnvelopeFields.Paths
	}

	invert := false
	if filter.InvertEventSet != nil {
		invert = filter.InvertEventSet.Value
	}

	return NewFieldFilterWithEnvelope(filter.EventSet, fields, envelopeFields, filter.Action, invert)
}

// FieldFiltersFromGetEventsRequest returns a list of EventFieldFilter for
// a GetEventsRequest.
//
// nolint:revive // revive complains about stutter
func FieldFiltersFromGetEventsRequest(request *tetragon.GetEventsRequest) ([]*FieldFilter, error) {
	var filters []*FieldFilter

	for _, filter := range request.FieldFilters {
		if filter == nil {
			continue
		}

		ff, err := FieldFilterFromProto(filter)
		if err != nil {
			return nil, err
		}

		filters = append(filters, ff)
	}

	return filters, nil
}

// Filter filters the fields in the GetEventsResponse, keeping fields specified in the
// inclusion filter and discarding fields specified in the exclusion filter. Exclusion
// takes precedence over inclusion and an empty filter set will keep all remaining fields.
func (f *FieldFilter) Filter(event *tetragon.GetEventsResponse) (*tetragon.GetEventsResponse, error) {
	if len(f.eventSet) > 0 {
		// skip filtering by default unless the event set is inverted, in which case we
		// want to filter by default and skip only if we have a match
		skipFiltering := !f.invertEventSet
		eventProtoNum := tetragon.EventType_UNDEF

		rft := event.ProtoReflect()
		rft.Range(func(eventDesc protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
			if !isEventField(eventDesc) || !rft.Has(eventDesc) {
				return true
			}

			eventProtoNum = tetragon.EventType(eventDesc.Number())
			return false
		})

		for _, t := range f.eventSet {
			if t == eventProtoNum {
				// skip filtering if event set is inverted and we have a match, otherwise
				// don't skip filtering
				skipFiltering = f.invertEventSet
			}
		}

		if skipFiltering {
			return event, nil
		}
	}

	src := event.ProtoReflect()
	dst := src.New()
	var filterErrs []error
	src.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if !src.Has(fd) {
			return true
		}

		if isEventField(fd) {
			event := src.Get(fd).Message().Interface()
			dstEvent := dst.Mutable(fd).Message().Interface()
			err := fieldmask_utils.StructToStruct(f.fields, event, dstEvent)
			if err != nil {
				filterErrs = append(filterErrs, err)
			}
			return true
		}

		// Preserve all information that is not in the Event field. Envelope
		// fields can be selected or trimmed per listener through the separate
		// envelope_fields mask. Only allowlisted fields are subject to the
		// mask; protected fields such as time are always preserved.
		name := fixupSnakeCaseString(string(fd.Name()), true)
		if f.envelopeFields != nil {
			if _, filterable := filterableEnvelopeFields[name]; filterable {
				_, selected := f.envelopeFields[name]
				if f.envelopeInclude != selected {
					return true
				}
			}
		}
		dst.Set(fd, v)

		return true
	})

	if !src.IsValid() {
		return nil, errors.New("invalid event after field filter")
	}

	return dst.Interface().(*tetragon.GetEventsResponse), errors.Join(filterErrs...)
}
