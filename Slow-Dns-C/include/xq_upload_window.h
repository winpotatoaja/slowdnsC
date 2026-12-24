#ifndef SLOWDNS_XQ_UPLOAD_WINDOW_H
#define SLOWDNS_XQ_UPLOAD_WINDOW_H

#include <stddef.h>
#include <stdint.h>

#define SD_XQ_UPLOAD_REPLY_BATCH 256u
#define SD_XQ_UPLOAD_WINDOW_STEP 256u
#define SD_XQ_UPLOAD_WINDOW_MAX 1536u

typedef struct sd_xq_upload_window {
    uint64_t batch_started_at_ns;
    size_t replies_in_batch;
    size_t window;
    int batch_active;
} sd_xq_upload_window;

/*
 * Host-only model of Engine B's xqUploadWindow.reply.
 * The native embedded window starts at zero (Go zero-value initialization).
 */
int sd_xq_upload_window_init(sd_xq_upload_window *state);

/*
 * Record one reply at monotonic now_ns. target_interval_ns is the current
 * DNS-RTT EWMA supplied on this invocation. The first reply starts a batch;
 * it does not snapshot the target interval. On reply 256, the current call's
 * target is used:
 *   elapsed <= 3/4 target: window += 256, capped at 1536;
 *   elapsed <= target:     unchanged;
 *   elapsed > target:      window -= 256, floored at 0.
 * Returns 1 if the window changed, 0 if unchanged/incomplete, -1 on invalid
 * arguments or clock regression.
 */
int sd_xq_upload_window_reply(sd_xq_upload_window *state,
                              uint64_t now_ns,
                              uint64_t target_interval_ns);

#endif
