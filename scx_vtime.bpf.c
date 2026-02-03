#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* Shared DSQ */
#define SHARED_DSQ_ID 0

#define BPF_STRUCT_OPS(name, args...) \
    SEC("struct_ops/" #name)          \
    BPF_PROG(name, ##args)

#define BPF_STRUCT_OPS_SLEEPABLE(name, args...) \
    SEC("struct_ops.s/" #name)                  \
    BPF_PROG(name, ##args)

static __always_inline bool time_before(u64 a, u64 b)
{
    return (__s64)(a - b) < 0;
}

/*
 * Global virtual time.
 * This represents "where the scheduler is" in virtual time.
 */
static u64 vtime_now;

/*
 * Create the shared DSQ.
 */
s32 BPF_STRUCT_OPS_SLEEPABLE(sched_init)
{
    return scx_bpf_create_dsq(SHARED_DSQ_ID, -1);
}

/*
 * Enqueue a task using virtual time ordering.
 */
int BPF_STRUCT_OPS(sched_enqueue, struct task_struct *p, u64 enq_flags)
{
    u64 vtime = p->scx.dsq_vtime;

    /*
     * Prevent tasks from accumulating too much credit while sleeping.
     * Clamp vtime to at most one slice behind global time.
     */
    if (time_before(vtime, vtime_now - SCX_SLICE_DFL))
        vtime = vtime_now - SCX_SLICE_DFL;

    bpf_printk("sched_ext: enqueue pid=%d vtime=%llu now=%llu\n",
               p->pid, vtime, vtime_now);
    scx_bpf_dsq_insert_vtime(
        p,
        SHARED_DSQ_ID,
        SCX_SLICE_DFL,
        vtime,
        enq_flags);

    return 0;
}

/*
 * Dispatch: move one task from shared DSQ to this CPU.
 */
int BPF_STRUCT_OPS(sched_dispatch, s32 cpu, struct task_struct *prev)
{
    scx_bpf_dsq_move_to_local(SHARED_DSQ_ID);
    return 0;
}

/*
 * Called when a task actually starts running.
 * Advance global virtual time if needed.
 */
void BPF_STRUCT_OPS(sched_running, struct task_struct *p)
{
    if (time_before(vtime_now, p->scx.dsq_vtime))
        vtime_now = p->scx.dsq_vtime;
}

/*
 * Called when a task stops running.
 * Charge execution time to the task's virtual time.
 */
void BPF_STRUCT_OPS(sched_stopping, struct task_struct *p, bool runnable)
{
    u64 delta_exec;

    /*
     * How much of the slice was consumed?
     */
    delta_exec = SCX_SLICE_DFL - p->scx.slice;

    /*
     * Scale by inverse weight (lower weight = higher penalty).
     */
    p->scx.dsq_vtime += delta_exec * 100 / p->scx.weight;
    bpf_printk("sched_ext: stopping pid=%d delta_exec=%llu new_vtime=%llu\n",
               p->pid, delta_exec, p->scx.dsq_vtime);
}

/*
 * Called when task is first enabled under sched_ext.
 * Initialize its virtual time.
 */
void BPF_STRUCT_OPS(sched_enable, struct task_struct *p)
{
    p->scx.dsq_vtime = vtime_now;
}

/*
 * Scheduler ops
 */
SEC(".struct_ops.link")
struct sched_ext_ops sched_ops = {
    .enqueue = (void *)sched_enqueue,
    .dispatch = (void *)sched_dispatch,
    .running = (void *)sched_running,
    .stopping = (void *)sched_stopping,
    .enable = (void *)sched_enable,
    .init = (void *)sched_init,
    .flags = SCX_OPS_ENQ_LAST | SCX_OPS_KEEP_BUILTIN_IDLE,
    .name = "vtime_minimal_sched",
};

char _license[] SEC("license") = "GPL";
