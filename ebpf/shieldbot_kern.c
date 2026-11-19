// SPDX-License-Identifier: GPL-2.0-only
// Optional Linux telemetry for selected cgroups. No enforcement hooks.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct trace_event_raw_sys_enter {
    __u64 common;
    long id;
};

struct syscall_telemetry_event {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u64 syscall_id;
    __u32 tgid;
    __u32 tid;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u8);
} monitored_cgroups SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} shieldbot_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_events SEC(".maps");

SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u64 cgroup = bpf_get_current_cgroup_id();
    if (!bpf_map_lookup_elem(&monitored_cgroups, &cgroup))
        return 0;

    struct syscall_telemetry_event *event;
    event = bpf_ringbuf_reserve(&shieldbot_events, sizeof(*event), 0);
    if (!event) {
        __u32 index = 0;
        __u64 *dropped = bpf_map_lookup_elem(&dropped_events, &index);
        if (dropped)
            (*dropped)++;
        return 0;
    }

    __u64 pid = bpf_get_current_pid_tgid();
    event->timestamp_ns = bpf_ktime_get_ns();
    event->cgroup_id = cgroup;
    event->syscall_id = ctx->id;
    event->tgid = pid >> 32;
    event->tid = (__u32)pid;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
