#include "xq_upload_window.h"

#include <assert.h>
#include <stdio.h>

/* Feed exactly one 256-reply feedback batch using a constant target. */
static int complete_batch(sd_xq_upload_window *state,
                          uint64_t start_ns, uint64_t elapsed_ns,
                          uint64_t target_ns) {
    size_t i;
    int result = 0;

    for (i = 0u; i < SD_XQ_UPLOAD_REPLY_BATCH; ++i) {
        uint64_t now = start_ns;
        if (i == SD_XQ_UPLOAD_REPLY_BATCH - 1u)
            now += elapsed_ns;
        result = sd_xq_upload_window_reply(state, now, target_ns);
        assert(result >= 0);
    }
    return result;
}

static void test_native_initial_window_is_zero(void) {
    sd_xq_upload_window state;

    assert(sd_xq_upload_window_init(&state) == 0);
    assert(state.window == 0u);
    assert(state.replies_in_batch == 0u && state.batch_active == 0);
}

static void test_fast_batch_increases_window(void) {
    sd_xq_upload_window state;

    assert(sd_xq_upload_window_init(&state) == 0);
    assert(complete_batch(&state, 1000000000u, 749999999u,
                          1000000000u) == 1);
    assert(state.window == 256u);
    assert(state.replies_in_batch == 0u && state.batch_active == 0);
}

static void test_exact_three_quarters_increases_window(void) {
    sd_xq_upload_window state;

    assert(sd_xq_upload_window_init(&state) == 0);
    assert(complete_batch(&state, 1000000000u, 750000000u,
                          1000000000u) == 1);
    assert(state.window == 256u);
}

static void test_middle_band_holds_window(void) {
    sd_xq_upload_window state;

    assert(sd_xq_upload_window_init(&state) == 0);
    state.window = 512u;
    assert(complete_batch(&state, 1000000000u, 900000000u,
                          1000000000u) == 0);
    assert(state.window == 512u);
}

static void test_exact_target_holds_but_late_batch_decreases(void) {
    sd_xq_upload_window state;

    assert(sd_xq_upload_window_init(&state) == 0);
    state.window = 512u;
    assert(complete_batch(&state, 1000000000u, 1000000000u,
                          1000000000u) == 0);
    assert(state.window == 512u);

    assert(complete_batch(&state, 3000000000u, 1000000001u,
                          1000000000u) == 1);
    assert(state.window == 256u);
}

static void test_window_clamps_at_both_ends(void) {
    sd_xq_upload_window state;

    assert(sd_xq_upload_window_init(&state) == 0);
    state.window = 1536u;
    assert(complete_batch(&state, 1000000000u, 1u,
                          1000000000u) == 0);
    assert(state.window == 1536u);

    assert(sd_xq_upload_window_init(&state) == 0);
    state.window = 128u;
    assert(complete_batch(&state, 3000000000u, 2000000000u,
                          1000000000u) == 1);
    assert(state.window == 0u);
}

/*
 * The native reply method does not snapshot the target on reply #1.
 * The RTT EWMA passed on reply #256 controls the batch decision.
 */
static void test_uses_current_target_on_256th_reply(void) {
    sd_xq_upload_window state;
    size_t i;
    uint64_t start = 1000000000u;

    assert(sd_xq_upload_window_init(&state) == 0);

    for (i = 0u; i < SD_XQ_UPLOAD_REPLY_BATCH - 1u; ++i) {
        assert(sd_xq_upload_window_reply(
                   &state, start + i, 1000000000u) == 0);
    }
    assert(state.replies_in_batch == 255u);

    /* 1.4 s is late against the initial 1 s target, but fast against 2 s. */
    assert(sd_xq_upload_window_reply(
               &state, start + 1400000000u, 2000000000u) == 1);
    assert(state.window == 256u);
    assert(state.replies_in_batch == 0u && state.batch_active == 0);
}

static void test_each_batch_restarts_at_next_reply(void) {
    sd_xq_upload_window state;
    size_t i;

    assert(sd_xq_upload_window_init(&state) == 0);
    assert(complete_batch(&state, 1000000000u, 1u,
                          1000000000u) == 1);
    assert(state.window == 256u);
    for (i = 0u; i < 255u; ++i)
        assert(sd_xq_upload_window_reply(
                   &state, 2000000000u + i, 1000000000u) == 0);
    assert(state.replies_in_batch == 255u);
    assert(sd_xq_upload_window_reply(
               &state, 2000000255u, 1000000000u) == 1);
    assert(state.window == 512u);
}

static void test_invalid_state_and_clock_regression(void) {
    sd_xq_upload_window state;

    assert(sd_xq_upload_window_init(NULL) != 0);
    assert(sd_xq_upload_window_init(&state) == 0);
    assert(sd_xq_upload_window_reply(&state, 0u, 1u) != 0);
    assert(sd_xq_upload_window_reply(&state, 100u, 0u) != 0);
    assert(sd_xq_upload_window_reply(&state, 100u, 1000u) == 0);
    assert(sd_xq_upload_window_reply(&state, 99u, 1000u) != 0);
}

int main(void) {
    test_native_initial_window_is_zero();
    test_fast_batch_increases_window();
    test_exact_three_quarters_increases_window();
    test_middle_band_holds_window();
    test_exact_target_holds_but_late_batch_decreases();
    test_window_clamps_at_both_ends();
    test_uses_current_target_on_256th_reply();
    test_each_batch_restarts_at_next_reply();
    test_invalid_state_and_clock_regression();
    puts("Engine B XQ adaptive upload-window tests: PASS");
    return 0;
}
