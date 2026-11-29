#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <xtables.h>
int main(void)
{
    const char *names[] = {"socket", "kprobe/sys_read", "tracepoint/syscalls/sys_enter_open",
        "xdp", "classifier", "tc", "cgroup/connect4", "sk_msg", "lwt_in", "", "unknown"};
    get_kernel_version();
    printf("kernel %d\n", kernel_version);
    for (unsigned i = 0; i < sizeof(names)/sizeof(*names); ++i) {
        enum bpf_prog_type type = BPF_PROG_TYPE_UNSPEC;
        enum bpf_attach_type attach = 0;
        int rc = libbpf_prog_type_by_name(names[i], &type, &attach);
        printf("%u %d %d %d\n", i, rc, (int)type, (int)attach);
    }
    char error[256];
    for (int e = 0; e < 8; ++e) {
        int rc = libbpf_strerror(-e, error, sizeof(error));
        printf("error %d %d %s\n", e, rc, error);
    }
    return 0;
}
