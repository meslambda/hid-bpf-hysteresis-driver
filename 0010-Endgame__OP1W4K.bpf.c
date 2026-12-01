// SPDX-License-Identifier: GPL-2.0-only
#include "hid_bpf.h"
#include "hid_bpf_helpers.h"
#include "vmlinux.h"
#include <bpf/bpf_tracing.h>

struct scroll_state {
  u32 jiffies;
  u8 scroll_dir; // 0x01, 0xFF
};

HID_BPF_CONFIG(HID_DEVICE(BUS_USB, HID_GROUP_GENERIC, 0x3367, 0x1970),
               HID_DEVICE(BUS_USB, HID_GROUP_GENERIC, 0x3367, 0x1972));

struct scroll_state last_state SEC(".bss");

SEC("syscall")
int probe(struct hid_bpf_probe_args *ctx) {
  if (ctx->rdesc_size > 4 && ctx->rdesc[0] == 0x05 && // Usage Page
      ctx->rdesc[1] == 0x01 &&                        // Generic Desktop
      ctx->rdesc[2] == 0x09 &&                        // Usage
      ctx->rdesc[3] == 0x02)                          // Mouse
    ctx->retval = 0;
  else
    ctx->retval = -EINVAL;

  last_state.scroll_dir = 0x01;
  last_state.jiffies = bpf_jiffies64();

  return 0;
}

SEC(HID_BPF_DEVICE_EVENT)
int BPF_PROG(debounce_fix_event, struct hid_bpf_ctx *hid_ctx) {
  const int expected_length = 8;
  const int expected_report_id = 1;
  u32 jiffies;
  u8 *data = hid_bpf_get_data(hid_ctx, 0, expected_length);

  if (!data || data[6] == 0 || data[0] != expected_report_id)
    return 0;

  jiffies = bpf_jiffies64();
  if (last_state.scroll_dir != data[6] && jiffies - last_state.jiffies < 50) {
    last_state.jiffies -= 50;
    return data[6] = 0;
  }

  last_state.scroll_dir = data[6];
  last_state.jiffies = jiffies;
  return 0;
}

HID_BPF_OPS(op1w4k) = {
    .hid_device_event = (void *)debounce_fix_event,
};

char _license[] SEC("license") = "GPL";
