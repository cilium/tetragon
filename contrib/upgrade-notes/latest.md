## Upgrade notes

Read the upgrade notes carefully before upgrading Tetragon.
Depending on your setup, changes listed here might require a manual intervention.

* The `tetra cri` and `tetra glob` commands moved to `tetra debug cri` and
  `tetra debug glob`.
* Tetragon supports the same Kubernetes versions as upstream Kubernetes,
  currently 1.35 to 1.37, and CI tests the oldest of them. CI does not test
  older versions. Since v1.8.0, Kubernetes 1.31 and earlier reject the
  TracingPolicy CRDs.

### Agent Options

* The `--enable-export-aggregation`, `--export-aggregation-window-size` and
  `--export-aggregation-buffer-size` flags were removed. Aggregation was a no-op
  that forwarded every event unchanged. Tetragon now fails to start if these
  flags are passed on the command line, including through the Helm
  `tetragon.extraArgs` or `tetragon.argsOverride` values, so remove them before
  upgrading. If they are set in a configuration file, a configuration directory
  (such as the `tetragon-config` ConfigMap), or a `TETRAGON_` environment
  variable, they are ignored.

### Helm Values

* TBD

### TracingPolicy (k8s CRD)

* The TracingPolicy CRD now limits the number of hooks that can be defined within a single policy to a maximum of 128. If this limit is exceeded, the policy will be rejected by the Kubernetes API server. To resolve this, split your hooks across multiple TracingPolicies.
* The TracingPolicy CRD now restricts `returnArgAction` to `TrackSock` and
  `UntrackSock`. Since v1.8.0 the agent fails to load a policy with any other
  action; now the Kubernetes API server and the agent's policy parser reject
  it up front. The check is case-sensitive, so change spellings such as
  `tracksock` and remove an empty `returnArgAction: ""`.
* `resolve` paths are now checked more strictly when a policy is loaded. A
  leading or trailing dot (`.mm.pgd`, `file.f_path.`) and a field name right
  after an index (`a[0]b`) were accepted before and are now rejected. Write
  them as `mm.pgd`, `file.f_path` and `a[0].b`.
* `matchBinaries` and `matchParentBinaries` selectors must now have at least one
  entry in `values`, and entries must not be empty strings. Policies that
  do not meet these requirements are rejected.
* `matchPIDs`, `matchCapabilities`, `matchCapabilityChanges` and `matchNamespaceChanges` now enforce `MaxItems=1` validation.
  BPF code was already expecting this, but it was never properly enforced via CRD.

* The agent now rejects policies with selectors that were accepted before but
  had no effect:
  * `Override` in `matchReturnActions` on kprobes and fentries. Use `Override`
    in `matchActions` instead, on a hook without `return: true`.
  * `matchReturnArgs` and `matchReturnActions` on LSM hooks, tracepoints and
    USDTs. Remove them, or use a kprobe or uprobe with `return: true`.
  * `Override` with `argError: 0`, or without `argError`, on `security_*`
    hooks. Set `argError` to a non-zero value such as `-1`.
  * Enforcement actions (`Override`, `Signal`, `Sigkill`, `Set`,
    `NotifyEnforcer`) on fentries added through `selectorsMacros`. Use a
    kprobe instead.
* Hooks with `return: true` can no longer have `matchActions`, and the agent
  fails to load a policy that has them. These actions run when the function
  is called, before the return value is known. Move them to
  `matchReturnActions` (`rateLimit` now works there too), or remove
  `return: true` and `returnArg` if they don't need the return value. Kprobe
  `Override` only works in `matchActions`, so hooks that use it need
  `return: true` removed.

### Events (protobuf API)

* The `AggregationOptions` and `AggregationInfo` messages were removed, along
  with the `GetEventsRequest.aggregation_options` and
  `GetEventsResponse.aggregation_info` fields. The field numbers and names are
  reserved. Clients sending `aggregation_options` are unaffected on the wire,
  but code referencing these types or fields needs to be updated.

### Metrics

* For hooks with `return: true` (or a `returnCopy` argument), the `post`
  action of `tetragon_tracingpolicy_selector_actions_total` and of the policy
  stats is now counted when the function returns, once both halves of the
  event were sent, and for the selector that matched on return. It used to be
  counted when the function was called, for the first selector whose entry
  filters matched, even if the return selectors then dropped the event.
