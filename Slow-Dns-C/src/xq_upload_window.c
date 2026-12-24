#include "xq_upload_window.h"

int sd_xq_upload_window_init(sd_xq_upload_window *state,
                             size_t initial_window) {
    if (state == NULL || initial_window > SD_XQ_UPLOAD_WINDOW_MAX)
        return -1;

    state->batch_started_at_ns = 0u;
    state->target_interval_ns = 0u;
    state->replies_in_batch = 0u;
    state->window = initial_window;
    state->batch_active = 0;
    return 0;
}

static uint64_t three_quarters(uint64_t value) {
    return (value / 4u) * 3u + ((value % 4u) * 3u) / 4u;
}

int sd_xq_upload_window_reply(sd_xq_upload_window *state,
                              uint64_t now_ns,
                              uint64_t target_interval_ns) {
    uint64_t elapsed;
    uint64_t fast_threshold;
    uint64_t target_interval;

    if (state == NULL || now_ns == 0u || target_interval_ns == 0u)
        return -1;

    if (!state->batch_active) {
        state->batch_started_at_ns = now_ns;
        state->target_interval_ns = target_interval_ns;
        state->replies_in_batch = 1u;
        state->batch_active = 1;
        return 0;
    }

    if (now_ns < state->batch_started_at_ns)
        return -1;
    state->replies_in_batch++;

    if (state->replies_in_batch < SD_XQ_UPLOAD_REPLY_BATCH)
        return 0;

    elapsed = now_ns - state->batch_started_at_ns;
    target_interval = state->target_interval_ns;
    fast_threshold = three_quarters(target_interval);

    state->replies_in_batch = 0u;
    state->batch_started_at_ns = 0u;
    state->target_interval_ns = 0u;
    state->batch_active = 0;

    if (elapsed <= fast_threshold) {
        if (state->window < SD_XQ_UPLOAD_WINDOW_MAX) {
            size_t next = state->window + SD_XQ_UPLOAD_WINDOW_STEP;
            state->window = next > SD_XQ_UPLOAD_WINDOW_MAX
                                ? SD_XQ_UPLOAD_WINDOW_MAX
                                : next;
            return 1;
        }
        return 0;
    }

    if (elapsed > target_interval && state->window != 0u) {
        state->window = state->window > SD_XQ_UPLOAD_WINDOW_STEP
                            ? state->window - SD_XQ_UPLOAD_WINDOW_STEP
                            : 0u;
        return 1;
    }

    return 0;
}
