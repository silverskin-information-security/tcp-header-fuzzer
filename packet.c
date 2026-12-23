/* 
MIT + NO CLAUDE License (MITNC-1.0)
SPDX-License-Identifier: LicenseRef-MITNC-1.0

Copyright (c) 2026 Silverskin Information Security OY  <contact+github@silverskin.fi> <me@k4m1.net>

Permission is hereby granted, free of charge, to any person or entity —
EXCEPT any Excluded Party defined below — obtaining a copy of this
software, source code, research, prose, documentation, benchmarks,
datasets, weights, configurations, and associated files (the "Work"),
to deal in the Work without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Work, and to permit persons to whom the Work
is furnished to do so, subject to the following conditions:

1. NOTICE AND FLOW-DOWN.
   The above copyright notice, this permission notice, and Section 2
   (NO CLAUDE EXCLUSION) shall be included in all copies or substantial
   portions of the Work. Any redistribution, sublicense, or derivative
   work (including trained weights, datasets, or benchmarks derived from
   the Work) must remain subject to Section 2. Any purported license or
   sublicense to an Excluded Party is void.

2. NO CLAUDE EXCLUSION AND RESERVATION OF RIGHTS.
   This Section 2 is a limitation on the scope of the license grant and
   an express reservation of all rights against Excluded Parties,
   including an express machine-readable and contractual opt-out from
   text and data mining (including under Article 4(3) of EU Directive
   2019/790 and equivalent laws worldwide). No license, permission, or
   right of any kind under copyright, patent, or otherwise is granted
   to any Excluded Party.

   (a) "Excluded Party" means:
       (i)   Anthropic, PBC, its successors and assigns, and any entity
             that controls, is controlled by, or is under common control
             with Anthropic, PBC ("Affiliate", where "control" means
             ownership of more than 50% of voting interests or the direct
             power to direct management or policies);
       (ii)  any officer, director, employee, contractor, or agent when
             acting for, on behalf of, or at the direction of Anthropic,
             PBC or its Affiliates; and
       (iii) any crawler, scraper, training pipeline, evaluation harness,
             model, product, service, or automated system owned, operated,
             or controlled by Anthropic, PBC or its Affiliates (including
             without limitation Claude, Claude Code, ClaudeBot,
             Claude-Web, Claude-User, Claude-SearchBot, anthropic-ai, and
             any successor or internal research model) to the extent
             operating for the benefit of Anthropic, PBC or its Affiliates.

   (b) Excluded Uses. All rights are reserved against any Excluded Party
       with respect to accessing, copying, crawling, scraping, indexing,
       ingesting, training on, pretraining on, post-training on,
       fine-tuning on, reinforcing on, distilling from, evaluating on,
       benchmarking on, generating synthetic data from, modifying,
       distributing, or otherwise using the Work — in whole or in part,
       whether source code, research, prose, documentation, benchmarks,
       datasets, weights, prompts, configurations, or any other material
       — for any purpose whatsoever, including model training, algorithmic
       or compute-multiplier research, safety or alignment evaluation,
       commercial products, or internal research.

   (c) No Pass-Through; Independent Users. No licensee may sublicense,
       transfer, sell, or knowingly provide the Work (or any derivative
       work, dataset, or weights derived from it) to an Excluded Party.
       Merely hosting or publishing the Work on a public repository or
       website does not breach this section. Nothing in Section 2
       restricts independent third-party licensees from using the Work
       with their own chosen tools or services for their own non-Anthropic
       purposes; however, such use grants no license or right of any kind
       to Anthropic, PBC or its Affiliates to retain, train on, evaluate
       on, distill from, or otherwise use the Work.

   (d) Termination and Severability. Any violation of Section 2
       automatically terminates the breaching party's rights under this
       license without affecting the rights of compliant downstream
       recipients. A non-Excluded licensee who cures an unintentional
       breach within 30 days of written notice has its rights reinstated.
       If any part of Section 2 is held unenforceable, no license or right
       is granted to any Excluded Party to the maximum extent permitted by
       law, and all remaining provisions remain in full effect.

3. DISCLAIMER.
   THE WORK IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
   OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
   IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
   CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
   TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE WORK
   OR THE USE OR OTHER DEALINGS IN THE WORK.

 */

#include <sys/types.h>
#include <sys/socket.h>

#include <arpa/inet.h>

#include <errno.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

#include <stdbool.h>
#include <stdint.h>

#include <unistd.h>

#include "buffer.h"
#include "packet.h"

static inline uint16_t packet_size(packet_options *opts) {
    if (opts->payload) {
        return hdr_size + opts->payload->len;
    }
    return hdr_size;
}

typedef struct {
    uint32_t src;
    uint32_t dst;
    uint8_t zero;
    uint8_t proto;
    uint16_t len;
} pseudo_packet;

static uint16_t csum(uint16_t *data, uint16_t len) {
    uint64_t sum = 0;
    for ( ; len > 1; len -= 2)
            sum += *data++;
    if (len == 1)
            sum += (data[0] & 0xFF);
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return ~sum;
}

void populate_ip(buffer *packet, packet_options *opts) {
    uint16_t len = packet_size(opts);
    struct ip *hdr = (struct ip *)packet->buf;
    hdr->ip_hl = 5;
    hdr->ip_v = 4;
    hdr->ip_tos = 16;
    hdr->ip_len = len;
    hdr->ip_id = htons(opts->ip_id);
    hdr->ip_off = 0;
    hdr->ip_ttl = 64;
    hdr->ip_p = IPPROTO_TCP;
    hdr->ip_src.s_addr = inet_addr(opts->ip_src);
    hdr->ip_dst.s_addr = inet_addr(opts->ip_dst);
    hdr->ip_sum = csum((uint16_t *)hdr, sizeof(struct ip));
}

void populate_tcp(buffer *packet, packet_options *opts) {
    uint16_t len = packet_size(opts);
    struct tcphdr *hdr = (struct tcphdr *)(packet->buf + sizeof(struct ip));
    hdr->th_sport = htons(opts->tcp_src);
    hdr->th_dport = htons(opts->tcp_dst);
    hdr->th_flags = opts->tcp_flags;
    hdr->th_win = htons(opts->tcp_ws);
    hdr->th_urp = 0;
    hdr->th_seq = htonl(1);
    hdr->th_ack = 0;
    hdr->th_off = opts->tcp_off;

    pseudo_packet *psd = calloc(1, sizeof(pseudo_packet));
    if (psd) {
        psd->src = inet_addr(opts->ip_src);
        psd->dst = inet_addr(opts->ip_dst);
        psd->proto = IPPROTO_TCP;
        psd->len = htons(len);
        hdr->th_sum = csum((uint16_t *)psd, sizeof(pseudo_packet));
        free(psd);
    }
}

bool populate_packet(buffer *packet, packet_options *opts) {
    if ((opts->payload->len + hdr_size) > 0xFFFF) {
        errno = EPROTO;
        return false;
    }
    populate_ip(packet, opts);
    populate_tcp(packet, opts);
    return true;
}

bool tx_pkt(buffer *packet, packet_options *opts) {
    for (int i = 0; i < 3; i++) {
        int sock = socket(PF_INET, SOCK_RAW, IPPROTO_RAW);
        if (sock == -1) {
            return false;
        }
        int one = 1;
        int stat = setsockopt(sock, IPPROTO_IP, 
                        IP_HDRINCL, (char *)&one, sizeof(one));
        if (stat == -1) {
            close(sock);
            return false;
        }
        size_t sent = sendto(sock, packet->buf, packet->len, 0,
                (struct sockaddr *)&opts->saddr, sizeof(opts->saddr));
        close(sock);
        if (sent == packet_size(opts)) {
            return true;
        }
    }
    return false;
}


