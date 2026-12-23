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

#include "buffer.h"
#include "packet.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>

typedef struct {
    packet_options *p_opts;
    bool fuzz_off;
    bool fuzz_ws;
} fuzz_options;

void fuzz_flags(buffer *pkt, packet_options *opts, uint32_t max_iterations) {
    printf("Fuzzing TCP flags, this'll take a while...\n");
    for (uint8_t flags = 0; flags < 0xFF; flags++) {
        for (uint32_t i = 0; i < max_iterations; i++) {
            if ((i % 100) == 0) {
                printf("\rFLAGS: %x: %d / %d sent", flags, i, max_iterations);
            }
            opts->tcp_flags = flags;
            populate_packet(pkt, opts);
            bool stat = tx_pkt(pkt, opts);
            if (stat == false) {
                fprintf(stderr, "\nUnable to communicate with %s:%d: %s/%d\n",
                        opts->ip_dst, opts->tcp_dst, strerror(errno), errno);
                fprintf(stderr, "\nBailing out\n");
                return;
            }
        }
    }
    printf("\nDone\n");
}

void fuzz_hdr_off(buffer *pkt, packet_options *opts, uint32_t max_iterations) {
    printf("TCP Offset 0 -> 15\n");
    for (opts->tcp_off = 0; opts->tcp_off < 0xf; opts->tcp_off++) {
        fuzz_flags(pkt, opts, max_iterations);
    }
    opts->tcp_off = 5;
}

void fuzz_ws(buffer *pkt, packet_options *opts, uint32_t max_iterations) {
    printf("TCP WS 0 -> 65535\n");
    for (opts->tcp_ws = 0; opts->tcp_ws < 0xFFFF; opts->tcp_ws += 1024) {
        fuzz_flags(pkt, opts, max_iterations);
    }
    opts->tcp_ws = 0;
}

void usage(const char *name) {
    printf("Usage: %s <target IP> <target tcp port> [options]\n", name);
    printf("Options:\n");
    printf("-h:                    show this help window\n");
    printf("-sa <source-address>:  source IPv4 address to use (default: 192.168.20.20)\n");
    printf("-sp <source port>:     source TCP port to use (default: 1234)\n");
    printf("-fo:                   fuzz with incremental header offset\n");
    printf("-fw:                   fuzz with incremental window size\n");
}

const char *get_opt(int i, int argc, char *argv[]) {
    if ((i + 1) > argc) {
        return NULL;
    }
    return argv[i + 1];
}

int opt_is_set(const char *name, int argc, char *argv[]) {
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], name)) {
            return i;
        }
    }
    return 0;
}

fuzz_options *parse_args(int argc, char *argv[]) {
    if (argc < 2 || opt_is_set("-h", argc, argv)) {
        usage(argv[0]);
        return NULL;
    }
    fuzz_options *opts = calloc(1, sizeof(fuzz_options));
    if (!opts) {
        // ?!?
        return NULL;
    }
    opts->p_opts = calloc(1, sizeof(packet_options));
    if (!opts->p_opts) {
        free(opts);
        return NULL;
    }

    opts->p_opts->ip_dst = argv[1];
    opts->p_opts->tcp_dst = atoi(argv[2]);

    if (opt_is_set("-fo", argc, argv)) {
        opts->fuzz_off = true;
    }
    if (opt_is_set("-fw", argc, argv)) {
        opts->fuzz_ws = true;
    }

    int off = opt_is_set("-sa", argc, argv);
    if (off) {
        opts->p_opts->ip_src = get_opt(off, argc, argv);
    } else {
        opts->p_opts->ip_src = "192.168.20.20";
    }
    off = opt_is_set("-sp", argc, argv);
    if (off) {
        opts->p_opts->tcp_src = atoi(get_opt(off, argc, argv));
    } else {
        opts->p_opts->tcp_src = 1234;
    }

    return opts;
}

int main(int argc, char *argv[]) {
    buffer *pkt = new_buffer(hdr_size);
    fuzz_options *fops = parse_args(argc, argv);
    if (!fops) return 0;

    fops->p_opts->payload = new_buffer(0); // TODO
    fops->p_opts->ip_id = 128; // TODO
    fops->p_opts->tcp_off = 5;
    
    fops->p_opts->saddr.sin_addr.s_addr = inet_addr(fops->p_opts->ip_dst);
    fops->p_opts->saddr.sin_family = AF_INET;
    fops->p_opts->saddr.sin_port = htons(fops->p_opts->tcp_dst);
    fops->p_opts->saddr.sin_len = hdr_size;
    
    if (fops->fuzz_ws) {
        fuzz_ws(pkt, fops->p_opts, 65535);
    }
    if (fops->fuzz_off) {
        fuzz_hdr_off(pkt, fops->p_opts, 65535);
    }
    fuzz_flags(pkt, fops->p_opts, 65535);
}

