---
title: "Options"
weight: 3
description: "Pass options to hook"
---

It's possible to pass options through spec file as an array of name and value pairs:

```yaml
spec:
  options:
    - name: "option-1"
      value: "True"
    - name: "option-2"
      value: "10"
```

Options are processed per tracing policy. Some options apply to all hooks in the
policy; others apply only to specific hook types.

- [`Policy options`](#policy-options): options shared by all hook types.
- [`Kprobe Options`](#kprobe-options): options for kprobe hooks.
- [`Uprobe Options`](#uprobe-options): options for uprobe hooks.
- [`Fentry Options`](#fentry-options): options for fentry hooks.
- [`Lsm Options`](#lsm-options): options for lsm hooks.

## Policy options

- [`state-scoped-map-size`](#state-scoped-map-size): set the scoped state map size

### state-scoped-map-size

This option sets the maximum number of entries in the policy's map for
non-`System` scoped states. These states share one map across all hooks
in the policy. Each state that is set for a process or thread uses one entry
until an `UpdateState` action deletes it, even after the process or thread
exited, see [stateful policies](/docs/concepts/tracing-policy/selectors/#matchstates). When the map is full,
setting a new state fails.

When not set, the map is sized by the `--state-scoped-map-size` daemon flag
(default `32768`). Setting this option overrides the capacity for this policy
without changing other policies.

It takes a positive integer up to `4294967295` as value.

Example:

```yaml
spec:
  options:
    - name: "state-scoped-map-size"
      value: "65536"
```

## Kprobe options

- [`disable-kprobe-multi`](#disable-kprobe-multi): disable kprobe multi link

### disable-kprobe-multi

This option disables kprobe multi link interface for all the kprobes defined in
the spec file. If enabled, all the defined kprobes will be atached through standard
kprobe interface. It stays enabled for another spec file without this option.

It takes boolean as value, by default it's false.

Example:

```yaml
  options:
    - name: "disable-kprobe-multi"
      value: "1"
```

## Uprobe options

- [`disable-uprobe-multi`](#disable-uprobe-multi): disable uprobe multi link
- [`uprobe-heap-size`](#uprobe-heap-size): set the process call heap map size

### disable-uprobe-multi

This option disables uprobe multi link interface for all the uprobes defined in
the spec file. If enabled, all the defined uprobes will be atached through standard
uprobe interface. It stays enabled for another spec file without this option.

It takes boolean as value, by default it's false.

Example:

```yaml
  options:
    - name: "disable-uprobe-multi"
      value: "1"
```

### uprobe-heap-size

This option sets the maximum number of entries for following heap maps:

- `process_call_heap`
- `ratelimit_heap`
- `string_postfix_maps_heap`
- `string_prefix_maps_heap`
- `string_maps_heap`
- `buffer_heap_map`

used by uprobe and usdt sensors. It applies to both `uprobes` and `usdts`
defined in the spec file.

When not set, all maps above are shared globally across all policies and sized
by the `--uprobe-heap-size` daemon flag (default `32768`). Setting this option
makes the spec file use its own dedicated maps of the given size instead.

It takes a positive integer as value.

Example:

```yaml
  options:
    - name: "uprobe-heap-size"
      value: "65536"
```

## Fentry options

- [`fentry-heap-size`](#fentry-heap-size): set the process call heap map size

### fentry-heap-size

This option sets the maximum number of entries for following heap maps:

- `process_call_heap`
- `ratelimit_heap`
- `string_postfix_maps_heap`
- `string_prefix_maps_heap`
- `string_maps_heap`
- `buffer_heap_map`

used by the fentry sensor. It applies to all `fentries` defined in the spec
file, including their return (fexit) probes.

When not set, all maps above are shared globally across all policies and sized
by the `--fentry-heap-size` daemon flag (default `32768`). Setting this option
makes the spec file use its own dedicated maps of the given size instead.

It takes a positive integer as value.

Example:

```yaml
  options:
    - name: "fentry-heap-size"
      value: "65536"
```

## Lsm options

- [`lsm-heap-size`](#lsm-heap-size): set the process call heap map size

### lsm-heap-size

This option sets the maximum number of entries for following heap maps:

- `process_call_heap`
- `ratelimit_heap`
- `string_postfix_maps_heap`
- `string_prefix_maps_heap`
- `string_maps_heap`
- `buffer_heap_map`

used by the lsm sensor. It applies to all `lsmhooks` defined in the spec file.

When not set, all maps above are shared globally across all policies and sized
by the `--lsm-heap-size` daemon flag (default `32768`). Setting this option
makes the spec file use its own dedicated maps of the given size instead.

It takes a positive integer as value.

Example:

```yaml
  options:
    - name: "lsm-heap-size"
      value: "65536"
```
