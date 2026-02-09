// tick_submit_batch_twice.c
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <liburing.h>

static inline uint64_t nsec_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void die(const char *msg, int ret) {
    if (ret < 0) errno = -ret;
    perror(msg);
    exit(1);
}

static void run_once(struct io_uring *ring,
                     unsigned entries,
                     uint64_t total_ops,
                     int sqpoll_cpu,
                     int emit_logs,
                     unsigned ring_flags) {
    if (emit_logs) {
        if (sqpoll_cpu >= 0) {
            printf("entries=%u total_ops=%" PRIu64 " flags=0x%x sqpoll_cpu=%d\n",
                   entries, total_ops, ring_flags, sqpoll_cpu);
        } else {
            printf("entries=%u total_ops=%" PRIu64 " flags=0x%x\n",
                   entries, total_ops, ring_flags);
        }
    }

    uint64_t t_start = nsec_now();
    uint64_t last_sample_ns = t_start;
    uint64_t last_sample_submitted = 0;
    const uint64_t SAMPLE_NS = 100000000ull; // 0.1s
    int csv_header_printed = 0;

    uint64_t submitted = 0;
    uint64_t completed = 0;

    uint64_t max_backlog = 0;
    uint64_t ticks = 0;

    const unsigned CQ_BATCH = 64;
    struct io_uring_cqe *cqes[CQ_BATCH];

    while (completed < total_ops) {
        ticks++;

        // 1) tick마다 completion 있으면 전부 처리
        while (1) {
            unsigned got = io_uring_peek_batch_cqe(ring, cqes, CQ_BATCH);
            if (!got) break;

            for (unsigned i = 0; i < got; i++) {
                io_uring_cqe_seen(ring, cqes[i]);
            }
            completed += got;
            if (completed >= total_ops) break;
        }
        if (completed >= total_ops) break;

        // backlog 관측
        uint64_t backlog = submitted - completed;
        if (backlog > max_backlog) max_backlog = backlog;

        // 2) get_sqe 성공하는 동안 최대 16만큼 batching
        unsigned enq = 0;
        while (submitted < total_ops && enq < 16) {
            struct io_uring_sqe *sqe = io_uring_get_sqe(ring);
            if (!sqe) break;

            io_uring_prep_nop(sqe);
            sqe->user_data = submitted;  // uint64_t OK
            submitted++;
            enq++;
        }

        // 3) 배치가 있으면 submit 1회
        if (enq > 0) {
            int ret = io_uring_submit(ring);
            if (ret < 0) die("io_uring_submit", ret);
        }

        if (emit_logs) {
            // 주기별 SQE 제출 속도 로그 (0.1s)
            uint64_t now_ns = nsec_now();
            if (now_ns - last_sample_ns >= SAMPLE_NS) {
                double dt = (double)(now_ns - last_sample_ns) / 1e9;
                uint64_t delta = submitted - last_sample_submitted;
                double rate = dt > 0.0 ? (double)delta / dt : 0.0;
                printf("submit_rate interval=%.6f sec, submitted_delta=%" PRIu64
                       ", submit_rate=%.2f sqe/s, submitted_total=%" PRIu64
                       ", completed=%" PRIu64 "\n",
                       dt, delta, rate, submitted, completed);
                if (!csv_header_printed) {
                    printf("submit_rate_csv,interval_sec,submitted_delta,submit_rate_sqe_s,submitted_total,completed\n");
                    csv_header_printed = 1;
                }
                printf("submit_rate_csv,%.6f,%" PRIu64 ",%.2f,%" PRIu64 ",%" PRIu64 "\n",
                       dt, delta, rate, submitted, completed);
                fflush(stdout);
                last_sample_ns = now_ns;
                last_sample_submitted = submitted;
            }
        }
    }

    uint64_t t_end = nsec_now();
    double sec = (double)(t_end - t_start) / 1e9;

    if (emit_logs) {
        printf("done. submitted=%" PRIu64 " completed=%" PRIu64 " ticks=%" PRIu64 "\n",
               submitted, completed, ticks);
        printf("elapsed=%.6f sec, throughput=%.2f ops/s, max_backlog=%" PRIu64 "\n",
               sec, (double)completed / sec, max_backlog);
    }
}

int main(int argc, char **argv) {
    unsigned entries = 4096;
    uint64_t total_ops = 0;
    int sqpoll_cpu = -1;
    uint64_t warmup_ops = 0;

    if (argc >= 2) entries = (unsigned)atoi(argv[1]);
    if (argc >= 3) total_ops = (uint64_t)strtoull(argv[2], NULL, 10);
    if (argc >= 4) sqpoll_cpu = atoi(argv[3]);
    if (argc >= 5) warmup_ops = (uint64_t)strtoull(argv[4], NULL, 10);

    if (!entries || !total_ops) {
        fprintf(stderr,
                "Usage: %s <sq_entries> <total_ops> [sqpoll_cpu] [warmup_ops]\n",
                argv[0]);
        return 1;
    }

    if (!warmup_ops) warmup_ops = total_ops;

    struct io_uring ring;
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));

    // ---- SQPOLL 켜기 ----
    p.flags |= IORING_SETUP_SQPOLL;
    p.sq_thread_idle = 2000; // ms
    if (sqpoll_cpu >= 0) {
        p.flags |= IORING_SETUP_SQ_AFF;
        p.sq_thread_cpu = sqpoll_cpu;
    }

    // CQ를 SQ의 16배로
    p.flags |= IORING_SETUP_CQSIZE;
    p.cq_entries = entries * 8;

    int ret = io_uring_queue_init_params(entries, &ring, &p);
    if (ret < 0) die("io_uring_queue_init_params", ret);

    // 1) warmup: no logs to avoid polluting parsers
    run_once(&ring, entries, warmup_ops, sqpoll_cpu, 0, p.flags);
    // 2) measured run: identical to tick_submit_batch outputs
    run_once(&ring, entries, total_ops, sqpoll_cpu, 1, p.flags);

    io_uring_queue_exit(&ring);
    return 0;
}
