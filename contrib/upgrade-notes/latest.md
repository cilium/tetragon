## Upgrade notes

Read the upgrade notes carefully before upgrading Tetragon.
Depending on your setup, changes listed here might require a manual intervention.

* TBD

### Agent Options

* TBD

### Helm Values

* TBD

### TracingPolicy (k8s CRD)

* The TracingPolicy CRD now limits the number of hooks that can be defined within a single policy to a maximum of 128. If this limit is exceeded, the policy will be rejected by the Kubernetes API server. To resolve this, split your hooks across multiple TracingPolicies.

* `matchBinaries` and `matchParentBinaries` selectors must now have at least one
  entry in `values`, and entries must not be empty strings. Policies that
  do not meet these requirements are rejected.

* The agent now rejects policies with selectors that were accepted before but
  had no effect:
  * `Override` in `matchReturnActions` on kprobes and fentries. Use `Override`
    in `matchActions` instead.
  * `matchReturnArgs` and `matchReturnActions` on LSM hooks, tracepoints and
    USDTs. Remove them, or use a kprobe or uprobe with `return: true`.
  * `Override` with `argError: 0`, or without `argError`, on `security_*`
    hooks. Set `argError` to a non-zero value such as `-1`.
  * Enforcement actions (`Override`, `Signal`, `Sigkill`, `Set`,
    `NotifyEnforcer`) on fentries added through `selectorsMacros`. Use a
    kprobe instead.

### Events (protobuf API)

* TBD

### Metrics

* TBD
