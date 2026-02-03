#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// #define GLOBAL_DSQ_ID 0

#define BPF_STRUCT_OPS(name, args...) \
    SEC("struct_ops/" #name) BPF_PROG(name, ##args)

#define BPF_STRUCT_OPS_SLEEPABLE(name, args...)	\
    SEC("struct_ops.s/"#name)							      \
    BPF_PROG(name, ##args)

// s32 BPF_STRUCT_OPS_SLEEPABLE(sched_init) {
//     return scx_bpf_create_dsq(GLOBAL_DSQ_ID, -1);
// }

int BPF_STRUCT_OPS(sched_enqueue, struct task_struct *p, u64 enq_flags) {
    
    // p->mm describes user process memory space
    if (p->mm == NULL) {
        scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, enq_flags);
        return 0;
    }

    scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
    return 0;
}

int BPF_STRUCT_OPS(sched_dispatch, s32 cpu, struct task_struct *prev) {
    if (prev) {
        bpf_printk("sched_ext: cpu=%d pid=%d\n",
                   cpu, prev->pid);
    }
	
    if (cpu != 0)
        return 0;

    scx_bpf_dsq_move_to_local(SCX_DSQ_GLOBAL);    
    return 0;
}

SEC(".struct_ops.link")
struct sched_ext_ops sched_ops = {
    // .init       = (void *)sched_init,
    .enqueue    = (void *)sched_enqueue,
    .dispatch   = (void *)sched_dispatch,
    .flags      = SCX_OPS_KEEP_BUILTIN_IDLE,
    .name       = "limit_cpu_sched",
};

char _license[] SEC("license") = "GPL";

/* 
    Performance Analysis:
    Run ./burn to create CPU load
    In another terminal run htop and observe that only CPU 0 is utilized
*/