#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* 1 second time slice */
#define SLICE_NS 1000000000ULL

/* 100 microsecond time slice */
// #define SLICE_NS 100000ULL

#define BPF_STRUCT_OPS(name, args...)	\
    SEC("struct_ops/"#name)	BPF_PROG(name, ##args)

int BPF_STRUCT_OPS(sched_enqueue, struct task_struct *p, u64 enq_flags) {
    scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SLICE_NS, enq_flags);
    return 0;
}

SEC(".struct_ops.link")
struct sched_ext_ops sched_ops = {
    .enqueue    = (void *)sched_enqueue,
    .name       = "vary_time_slice_scheduler",
};

char _license[] SEC("license") = "GPL";


/*  Performance Analysis:
    Run ./burn to create CPU load
    In another terminal run sudo perf stat --timeout 20000 -e context-switches ./burn
*/