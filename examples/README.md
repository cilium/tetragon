# Examples

This folder contains examples of resources YAML and configuration files.

- The [`policylibrary`](policylibrary) directory contains example policies
  (TracingPolicy custom resources). These examples are generally well
  documented, either in the file itself or in Tetragon documentation.
- See [`tracingpolicy`](tracingpolicy) directory for more policy examples.
  The policies in this directory are provided as a samples only, and do not provide any security
  observability guarantees. Users are strongly encouraged to evaluate the functionality defined in
  this policy and make any modifications necessary to achieve their desired security posture.
- See [`configuration`](configuration) directory for an example of
  configuration file for Tetragon and and directory structure.

## How to deploy a TracingPolicy example

Let's take `tracingpolicy/write.yaml` arbitrarly as an example.

### Kubernetes

```shell
kubectl apply -f tracingpolicy/write.yaml
```

### Standalone

Pass the file with the `--tracing-policy` flag:
```shell
sudo ./tetragon --bpf-lib bpf/objs --tracing-policy tracingpolicy/write.yaml
```

### Tetra CLI

Or use `tetra` CLI against a running Tetragon instance:
```shell
tetra tracingpolicy add tracingpolicy/write.yaml
```

## Policies by use case

The tables below list the example policies under this directory by use
case. **Enforcement** policies take an action such as `Sigkill` or
`Override`; **Observability** policies only generate events.

### Process monitoring

Process lifecycle and runtime behavior: process execution, system calls,
signals, shared library loading, and user-space and kernel function
calls.

| Policy | Hooks | Type |
| --- | --- | --- |
| [`tracingpolicy/deny-namespace-access.yaml`](tracingpolicy/deny-namespace-access.yaml) | `sys_setns` | Enforcement |
| [`tracingpolicy/killer.yaml`](tracingpolicy/killer.yaml) | `sys_enter` | Enforcement |
| [`tracingpolicy/list-generated-ftrace.yaml`](tracingpolicy/list-generated-ftrace.yaml) | `list:ksys` | Observability |
| [`tracingpolicy/list-syscalls-generated.yaml`](tracingpolicy/list-syscalls-generated.yaml) | `list:all-syscalls` | Observability |
| [`tracingpolicy/list-syscalls-tracepoint.yaml`](tracingpolicy/list-syscalls-tracepoint.yaml) | `sys_enter` | Observability |
| [`tracingpolicy/list-syscalls.yaml`](tracingpolicy/list-syscalls.yaml) | `list:syscalls` | Observability |
| [`tracingpolicy/loader.yaml`](tracingpolicy/loader.yaml) | `loader` | Observability |
| [`tracingpolicy/lsm-parent-comm.yaml`](tracingpolicy/lsm-parent-comm.yaml) | `bprm_check_security` | Observability |
| [`tracingpolicy/lsm_bprm_check.yaml`](tracingpolicy/lsm_bprm_check.yaml) | `bprm_check_security` | Enforcement |
| [`tracingpolicy/lsm_track_grandparent.yml`](tracingpolicy/lsm_track_grandparent.yml) | `bprm_check_security` | Observability |
| [`tracingpolicy/namespace-access.yaml`](tracingpolicy/namespace-access.yaml) | `sys_setns` | Observability |
| [`tracingpolicy/process-exec/process-exec-elf-begin.yaml`](tracingpolicy/process-exec/process-exec-elf-begin.yaml) | `security_bprm_creds_from_file` | Observability |
| [`tracingpolicy/rawtp-arg.yaml`](tracingpolicy/rawtp-arg.yaml) | `sched_process_exec` | Observability |
| [`tracingpolicy/rawtp-basic.yaml`](tracingpolicy/rawtp-basic.yaml) | `sched_process_exec` | Observability |
| [`tracingpolicy/rawtp-resolve.yaml`](tracingpolicy/rawtp-resolve.yaml) | `sched_process_exec` | Observability |
| [`tracingpolicy/rawtp.yaml`](tracingpolicy/rawtp.yaml) | `sched_process_exec` | Observability |
| [`tracingpolicy/security_bprm_check.yaml`](tracingpolicy/security_bprm_check.yaml) | `security_bprm_check` | Observability |
| [`tracingpolicy/sys_ptrace.yaml`](tracingpolicy/sys_ptrace.yaml) | `sys_ptrace` | Observability |
| [`tracingpolicy/uprobe-binaries.yaml`](tracingpolicy/uprobe-binaries.yaml) | `malloc` | Observability |
| [`tracingpolicy/uprobe-caller.yaml`](tracingpolicy/uprobe-caller.yaml) | `func2` | Observability |
| [`tracingpolicy/uprobe-digest-example.yaml`](tracingpolicy/uprobe-digest-example.yaml) | `main` | Observability |
| [`tracingpolicy/uprobe-host.yaml`](tracingpolicy/uprobe-host.yaml) | `_start` | Observability |
| [`tracingpolicy/uprobe-pid.yaml`](tracingpolicy/uprobe-pid.yaml) | `readline` | Observability |
| [`tracingpolicy/uprobe-with-selectors.yaml`](tracingpolicy/uprobe-with-selectors.yaml) | `readline` | Observability |
| [`tracingpolicy/uprobe.yaml`](tracingpolicy/uprobe.yaml) | `readline`, `main` | Observability |
| [`tracingpolicy/usdt-set.yaml`](tracingpolicy/usdt-set.yaml) | `USDT` | Observability |
| [`tracingpolicy/usdt.yaml`](tracingpolicy/usdt.yaml) | `USDT` | Observability |
| [`tracingpolicy/write.yaml`](tracingpolicy/write.yaml) | `sys_write` | Observability |

### Process credentials

Changes to process identity and privileges: user and group IDs, Linux
capabilities, and credential changes.

| Policy | Hooks | Type |
| --- | --- | --- |
| [`policylibrary/privileges/privileges-raise.yaml`](policylibrary/privileges/privileges-raise.yaml) | `security_capset`, `create_user_ns`, `__sys_setuid` (+7) | Observability |
| [`policylibrary/privileges/privileges-setuid-root.yaml`](policylibrary/privileges/privileges-setuid-root.yaml) | `__sys_setuid`, `__sys_setgid`, `__sys_setreuid` (+5) | Observability |
| [`tracingpolicy/fd_install_cap_changes.yaml`](tracingpolicy/fd_install_cap_changes.yaml) | `fd_install` | Observability |
| [`tracingpolicy/fd_install_caps.yaml`](tracingpolicy/fd_install_caps.yaml) | `fd_install` | Observability |
| [`tracingpolicy/fd_install_ns.yaml`](tracingpolicy/fd_install_ns.yaml) | `fd_install` | Observability |
| [`tracingpolicy/fd_install_ns_host.yaml`](tracingpolicy/fd_install_ns_host.yaml) | `fd_install` | Observability |
| [`tracingpolicy/kprobe_commit_creds.yaml`](tracingpolicy/kprobe_commit_creds.yaml) | `commit_creds` | Observability |
| [`tracingpolicy/process-credentials/creds-capability-usage.yaml`](tracingpolicy/process-credentials/creds-capability-usage.yaml) | `cap_capable` | Observability |
| [`tracingpolicy/process-credentials/process-creds-changed.yaml`](tracingpolicy/process-credentials/process-creds-changed.yaml) | `commit_creds`, `override_creds`, `revert_creds` | Observability |
| [`tracingpolicy/process-credentials/process-creds-installed.yaml`](tracingpolicy/process-credentials/process-creds-installed.yaml) | `commit_creds` | Observability |
| [`tracingpolicy/process-credentials/process.credentials.changes.at.syscalls.yaml`](tracingpolicy/process-credentials/process.credentials.changes.at.syscalls.yaml) | `sys_setuid`, `sys_setgid`, `sys_setreuid` (+5) | Observability |
| [`tracingpolicy/sandbox/linux-namespaces/kill_unprivileged_user_namespace.yaml`](tracingpolicy/sandbox/linux-namespaces/kill_unprivileged_user_namespace.yaml) | `create_user_ns` | Enforcement |
| [`tracingpolicy/sandbox/linux-namespaces/kill_unprivileged_user_namespace_in_pid_namespace.yaml`](tracingpolicy/sandbox/linux-namespaces/kill_unprivileged_user_namespace_in_pid_namespace.yaml) | `create_user_ns` | Enforcement |
| [`tracingpolicy/sys_setuid.yaml`](tracingpolicy/sys_setuid.yaml) | `sys_setuid` | Observability |

### File monitoring

Filesystem activity: file and directory access, file creation and
modification, and symbolic and hard links.

| Policy | Hooks | Type |
| --- | --- | --- |
| [`other/file-block-kubectl-exec-access.yaml`](other/file-block-kubectl-exec-access.yaml) | `security_file_open` | Enforcement |
| [`quickstart/file_monitoring.yaml`](quickstart/file_monitoring.yaml) | `security_file_permission`, `security_mmap_file`, `security_path_truncate` | Observability |
| [`quickstart/file_monitoring_enforce.yaml`](quickstart/file_monitoring_enforce.yaml) | `security_file_permission`, `security_mmap_file`, `security_path_truncate` | Enforcement |
| [`tracingpolicy/file-monitoring-filtered.yaml`](tracingpolicy/file-monitoring-filtered.yaml) | `security_file_permission` | Observability |
| [`tracingpolicy/filename_monitoring.yaml`](tracingpolicy/filename_monitoring.yaml) | `security_file_permission`, `security_mmap_file`, `security_path_truncate` | Observability |
| [`tracingpolicy/filename_monitoring_filtered.yaml`](tracingpolicy/filename_monitoring_filtered.yaml) | `security_file_permission`, `security_mmap_file`, `security_path_truncate` | Observability |
| [`tracingpolicy/hardlink-observe.yaml`](tracingpolicy/hardlink-observe.yaml) | `sys_linkat` | Observability |
| [`tracingpolicy/hardlink-override.yaml`](tracingpolicy/hardlink-override.yaml) | `sys_linkat` | Enforcement |
| [`tracingpolicy/lsm-inode-copy-up.yaml`](tracingpolicy/lsm-inode-copy-up.yaml) | `security_inode_copy_up` | Observability |
| [`tracingpolicy/lsm_file_open.yaml`](tracingpolicy/lsm_file_open.yaml) | `file_open` | Observability |
| [`tracingpolicy/monitor-shadow-access-1.yaml`](tracingpolicy/monitor-shadow-access-1.yaml) | `fd_install` | Observability |
| [`tracingpolicy/monitor-shadow-access-2.yaml`](tracingpolicy/monitor-shadow-access-2.yaml) | `fd_install` | Observability |
| [`tracingpolicy/override-security.yaml`](tracingpolicy/override-security.yaml) | `security_inode_mkdir` | Enforcement |
| [`tracingpolicy/security_inode_follow_link.yaml`](tracingpolicy/security_inode_follow_link.yaml) | `security_inode_follow_link` | Observability |
| [`tracingpolicy/symlink-observe.yaml`](tracingpolicy/symlink-observe.yaml) | `sys_symlinkat` | Observability |
| [`tracingpolicy/symlink-override.yaml`](tracingpolicy/symlink-override.yaml) | `sys_symlinkat` | Enforcement |

### Network monitoring

Network activity: socket operations, packet transmission, network
interfaces, and protocol-specific events.

| Policy | Hooks | Type |
| --- | --- | --- |
| [`policylibrary/egress.yaml`](policylibrary/egress.yaml) | `tcp_connect` | Observability |
| [`policylibrary/sshd.yaml`](policylibrary/sshd.yaml) | `sk_alloc`, `sk_free`, `tcp_set_state` (+2) | Observability |
| [`quickstart/network_egress_cluster.yaml`](quickstart/network_egress_cluster.yaml) | `tcp_connect` | Observability |
| [`quickstart/network_egress_cluster_enforce.yaml`](quickstart/network_egress_cluster_enforce.yaml) | `tcp_connect` | Enforcement |
| [`tracingpolicy/af-alg-bind.yaml`](tracingpolicy/af-alg-bind.yaml) | `security_socket_bind` | Observability |
| [`tracingpolicy/datagram-with-selectors.yaml`](tracingpolicy/datagram-with-selectors.yaml) | `__cgroup_bpf_run_filter_skb` | Observability |
| [`tracingpolicy/datagram-with-sock-tracking.yaml`](tracingpolicy/datagram-with-sock-tracking.yaml) | `sk_alloc`, `__sk_free`, `__cgroup_bpf_run_filter_skb` | Observability |
| [`tracingpolicy/datagram.yaml`](tracingpolicy/datagram.yaml) | `__cgroup_bpf_run_filter_skb` | Observability |
| [`tracingpolicy/datagram_518.yaml`](tracingpolicy/datagram_518.yaml) | `sk_alloc`, `__sk_free`, `sk_filter_trim_cap` (+3) | Observability |
| [`tracingpolicy/dev_hard_start_xmit.yaml`](tracingpolicy/dev_hard_start_xmit.yaml) | `dev_hard_start_xmit` | Observability |
| [`tracingpolicy/dev_queue_xmit.yaml`](tracingpolicy/dev_queue_xmit.yaml) | `dev_queue_xmit` | Observability |
| [`tracingpolicy/dns-only-specified-servers.yaml`](tracingpolicy/dns-only-specified-servers.yaml) | `ip_output` | Enforcement |
| [`tracingpolicy/fentry.yaml`](tracingpolicy/fentry.yaml) | `tcp_connect`, `tcp_close` | Observability |
| [`tracingpolicy/open_dnsrequest.yaml`](tracingpolicy/open_dnsrequest.yaml) | `fd_install` | Observability |
| [`tracingpolicy/open_geturl.yaml`](tracingpolicy/open_geturl.yaml) | `fd_install` | Observability |
| [`tracingpolicy/openat_write.yaml`](tracingpolicy/openat_write.yaml) | `sys_openat` | Observability |
| [`tracingpolicy/security-socket-connect-block-others.yaml`](tracingpolicy/security-socket-connect-block-others.yaml) | `security_socket_connect` | Enforcement |
| [`tracingpolicy/security-socket-connect.yaml`](tracingpolicy/security-socket-connect.yaml) | `security_socket_connect` | Observability |
| [`tracingpolicy/socket-connect-address.yaml`](tracingpolicy/socket-connect-address.yaml) | `security_socket_connect` | Observability |
| [`tracingpolicy/tcp-accept.yaml`](tracingpolicy/tcp-accept.yaml) | `sk_alloc`, `__sk_free`, `tcp_set_state` (+2) | Observability |
| [`tracingpolicy/tcp-connect-fentry.yaml`](tracingpolicy/tcp-connect-fentry.yaml) | `tcp_connect` | Observability |
| [`tracingpolicy/tcp-connect-only-local-addrs.yaml`](tracingpolicy/tcp-connect-only-local-addrs.yaml) | `tcp_connect` | Enforcement |
| [`tracingpolicy/tcp-connect-only-private-addrs.yaml`](tracingpolicy/tcp-connect-only-private-addrs.yaml) | `tcp_connect` | Enforcement |
| [`tracingpolicy/tcp-connect-with-selectors.yaml`](tracingpolicy/tcp-connect-with-selectors.yaml) | `tcp_connect`, `tcp_close`, `tcp_sendmsg` | Observability |
| [`tracingpolicy/tcp-connect.yaml`](tracingpolicy/tcp-connect.yaml) | `tcp_connect`, `tcp_close`, `tcp_sendmsg` | Observability |
| [`tracingpolicy/tcp-listen.yaml`](tracingpolicy/tcp-listen.yaml) | `sk_alloc`, `__sk_free`, `inet_csk_listen_start` | Observability |
| [`tracingpolicy/tty.yaml`](tracingpolicy/tty.yaml) | `tty_write` | Observability |
| [`tracingpolicy/tty_54.yaml`](tracingpolicy/tty_54.yaml) | `tty_write` | Observability |

### System integrity

Privileged and security-sensitive system operations: kernel modules,
BPF, filesystem mounts, namespaces, and system time.

| Policy | Hooks | Type |
| --- | --- | --- |
| [`policylibrary/bpf.yaml`](policylibrary/bpf.yaml) | `bpf_check`, `security_perf_event_alloc`, `security_bpf_map_alloc` (+3) | Observability |
| [`policylibrary/library.yaml`](policylibrary/library.yaml) | `loader` | Observability |
| [`policylibrary/modules.yaml`](policylibrary/modules.yaml) | `security_kernel_module_request`, `security_kernel_read_file` | Observability |
| [`tracingpolicy/binary-ima-hash.yaml`](tracingpolicy/binary-ima-hash.yaml) | `bprm_check_security` | Observability |
| [`tracingpolicy/bpf.yaml`](tracingpolicy/bpf.yaml) | `bpf_check`, `security_perf_event_alloc`, `security_bpf_map_alloc` (+1) | Observability |
| [`tracingpolicy/host-changes/monitor-kernel-modules.yaml`](tracingpolicy/host-changes/monitor-kernel-modules.yaml) | `security_kernel_module_request`, `security_kernel_read_file`, `do_init_module` (+1) | Observability |
| [`tracingpolicy/host-changes/monitor-signed-kernel-modules.yaml`](tracingpolicy/host-changes/monitor-signed-kernel-modules.yaml) | `security_kernel_module_request`, `security_kernel_read_file`, `find_module_sections` | Observability |
| [`tracingpolicy/modules-nohost.yaml`](tracingpolicy/modules-nohost.yaml) | `security_kernel_module_request`, `security_kernel_read_file`, `security_kernel_load_data` | Enforcement |
| [`tracingpolicy/mount-example.yaml`](tracingpolicy/mount-example.yaml) | `sys_mount` | Observability |
| [`tracingpolicy/sys_clock_settime.yaml`](tracingpolicy/sys_clock_settime.yaml) | `sys_clock_settime` | Observability |
| [`tracingpolicy/sys_mount.yaml`](tracingpolicy/sys_mount.yaml) | `sys_mount` | Observability |
| [`tracingpolicy/sys_pivot_root.yaml`](tracingpolicy/sys_pivot_root.yaml) | `sys_pivot_root` | Observability |

### CVEs

Detection or mitigation of specific publicly disclosed vulnerabilities (CVEs).

| Policy | Hooks | Type |
| --- | --- | --- |
| [`tracingpolicy/cves/cve-2023-2640-overlayfs-ubuntu.yaml`](tracingpolicy/cves/cve-2023-2640-overlayfs-ubuntu.yaml) | `security_inode_copy_up_xattr` | Enforcement |
| [`tracingpolicy/cves/cve-2024-3094-xz-ssh.yaml`](tracingpolicy/cves/cve-2024-3094-xz-ssh.yaml) | `security_mmap_file` | Observability |
| [`tracingpolicy/cves/cve-2026-65960.yaml`](tracingpolicy/cves/cve-2026-65960.yaml) | `security_socket_connect` | Enforcement |

### Other

Generic examples and demos that do not fit the other use cases.

| Policy | Hooks | Type |
| --- | --- | --- |
| [`tracingpolicy/raw_syscalls.yaml`](tracingpolicy/raw_syscalls.yaml) | `sys_enter` | Observability |
| [`tracingpolicy/stack_traces.yaml`](tracingpolicy/stack_traces.yaml) | `kfree_skb_reason` | Observability |
| [`tracingpolicy/sys_lseek.yaml`](tracingpolicy/sys_lseek.yaml) | `sys_lseek` | Observability |
| [`tracingpolicy/tracepoint-sys-enter.yaml`](tracingpolicy/tracepoint-sys-enter.yaml) | `sys_enter` | Observability |
