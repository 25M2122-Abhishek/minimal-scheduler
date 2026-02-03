#include "vmlinux.h"         
#include <bpf/bpf_helpers.h> 
#include <bpf/bpf_tracing.h>

#define BPF_STRUCT_OPS(name, args...)	\
    SEC("struct_ops/"#name)	BPF_PROG(name, ##args)

s32 BPF_STRUCT_OPS(simple_select_cpu, struct task_struct *p, s32 prev_cpu, u64 enq_flags)
{
        s32 cpu;
        bool is_idle = false;

        cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, enq_flags, &is_idle);
        bpf_printk("select_cpu: pid=%d cpu=%d\n", p->pid, cpu);
        return cpu;
}

SEC(".struct_ops.link")
struct sched_ext_ops sched_ops = {
    .select_cpu = (void *)simple_select_cpu,
    .name       = "simple_select_cpu_sched"
};

char _license[] SEC("license") = "GPL";


/*  Performance Analysis:
    Run ./burn to create CPU load
    In another terminal run sudo perf stat --timeout 20000 -e cpu-migrations ./burn
*/