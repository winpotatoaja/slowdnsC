#include "xq_paths.h"

/* Static native-path policy regression vectors. */

#include <assert.h>
#include <stdio.h>

static void test_no_response_paths_fan_out(void) {
    sd_xq_path_state paths[3] = {{0u}, {0u}, {0u}};
    size_t active[3];
    size_t active_count = 0u;
    sd_xq_path_plan plan;

    assert(sd_xq_paths_plan(paths, 3u, 1u, 100000000000u,
                            active, 3u, &active_count, &plan) == 0);
    assert(plan.mode == SD_XQ_PATH_SEND_FANOUT);
    assert(active_count == 0u);
    assert(plan.configured_path_count == 3u);
}

static void test_recent_response_selection_and_fallback_order(void) {
    const uint64_t now = 100000000000u;
    sd_xq_path_state paths[4] = {
        {now - 1000000000u},
        {now - SD_XQ_PATH_RECENT_WINDOW_NS},
        {now - SD_XQ_PATH_RECENT_WINDOW_NS - 1u},
        {0u}
    };
    size_t active[4];
    size_t active_count = 0u;
    size_t index = 0u;
    sd_xq_path_plan plan;

    assert(sd_xq_paths_plan(paths, 4u, 2u, now,
                            active, 4u, &active_count, &plan) == 0);
    assert(plan.mode == SD_XQ_PATH_SEND_ONE);
    assert(active_count == 2u);
    assert(active[0] == 0u && active[1] == 1u);
    assert(plan.start_offset == 1u);

    /* writeOne starts at the selected path, then wraps after a failure. */
    assert(sd_xq_paths_attempt_index(active, active_count,
                                     plan.start_offset, 0u, &index) == 0);
    assert(index == 1u);
    assert(sd_xq_paths_attempt_index(active, active_count,
                                     plan.start_offset, 1u, &index) == 0);
    assert(index == 0u);
}

static void test_rotation_and_periodic_fanout(void) {
    const uint64_t now = 50000000000u;
    sd_xq_path_state paths[3] = {
        {now - 1000000000u},
        {now - 1000000000u},
        {now - 1000000000u}
    };
    size_t active[3];
    size_t active_count = 0u;
    sd_xq_path_plan plan;

    assert(sd_xq_paths_plan(paths, 3u, 2u, now,
                            active, 3u, &active_count, &plan) == 0);
    assert(plan.mode == SD_XQ_PATH_SEND_ONE);
    assert(plan.start_offset == 1u);

    assert(sd_xq_paths_plan(paths, 3u, 3u, now,
                            active, 3u, &active_count, &plan) == 0);
    assert(plan.mode == SD_XQ_PATH_SEND_ONE);
    assert(plan.start_offset == 2u);

    assert(sd_xq_paths_plan(paths, 3u, 4u, now,
                            active, 3u, &active_count, &plan) == 0);
    assert(plan.mode == SD_XQ_PATH_SEND_ONE);
    assert(plan.start_offset == 0u);

    assert(sd_xq_paths_plan(paths, 3u, 16u, now,
                            active, 3u, &active_count, &plan) == 0);
    assert(plan.mode == SD_XQ_PATH_SEND_ONE);
    assert(sd_xq_paths_plan(paths, 3u, 17u, now,
                            active, 3u, &active_count, &plan) == 0);
    assert(plan.mode == SD_XQ_PATH_SEND_FANOUT);
}

static void test_expired_and_future_timestamps_are_inactive(void) {
    const uint64_t now = 90000000000u;
    sd_xq_path_state paths[3] = {
        {now - SD_XQ_PATH_RECENT_WINDOW_NS - 1u},
        {now + 100u},
        {now}
    };
    size_t active[3];
    size_t active_count = 0u;
    sd_xq_path_plan plan;

    assert(sd_xq_paths_plan(paths, 3u, 2u, now,
                            active, 3u, &active_count, &plan) == 0);
    assert(active_count == 1u);
    assert(active[0] == 2u);
    assert(plan.mode == SD_XQ_PATH_SEND_ONE);
    assert(sd_xq_path_note_response(&paths[0], now) == 0);
    assert(paths[0].last_response_at_ns == now);
}

static void test_invalid_inputs(void) {
    sd_xq_path_state path = {1u};
    size_t active[1];
    size_t active_count = 0u;
    sd_xq_path_plan plan;
    size_t index = 0u;

    assert(sd_xq_paths_plan(&path, 1u, 0u, 10u,
                            active, 1u, &active_count, &plan) != 0);
    assert(sd_xq_paths_plan(&path, 1u, 1u, 10u,
                            active, 0u, &active_count, &plan) != 0);
    assert(sd_xq_paths_plan(&path, 1u, 1u, 10u,
                            active, 1u, NULL, &plan) != 0);
    assert(sd_xq_paths_attempt_index(active, 0u, 0u, 0u, &index) != 0);
}

int main(void) {
    test_no_response_paths_fan_out();
    test_recent_response_selection_and_fallback_order();
    test_rotation_and_periodic_fanout();
    test_expired_and_future_timestamps_are_inactive();
    test_invalid_inputs();
    puts("Engine B XQ multi-resolver path selection tests: PASS");
    return 0;
}
