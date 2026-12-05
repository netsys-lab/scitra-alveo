// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef _CPU_HEADER_GUARD
#define _CPU_HEADER_GUARD

#define CPU_PORT 13666
#define CPU_HDR_SIZE_BYTES 4

typedef bit<8> to_cpu_reason_t;
const to_cpu_reason_t TO_CPU_REASON_INGRESS_SCMP = 1;
const to_cpu_reason_t TO_CPU_REASON_EGRESS_SCMP = 2;
const to_cpu_reason_t TO_CPU_REASON_EGRESS_ICMP = 3;
const to_cpu_reason_t TO_CPU_REASON_EGRESS_NEW_FLOW = 4;

// Header prepended to packets that are sent to the control program.
// The IPv6 header of such packets is rewritten so that the destination is the
// local host and the source is the remote host, i.e., the original destination
// of egress packets and the original source of ingress packets. The original
// next header value of the IPv6 header (egress) or SCION header (ingress) is
// preserved in next_hdr.
header cpu_h
{
    to_cpu_reason_t reason;
    bit<8>          next_hdr;
    bit<16>         reserved;
};

#endif // _CPU_HEADER_GUARD
