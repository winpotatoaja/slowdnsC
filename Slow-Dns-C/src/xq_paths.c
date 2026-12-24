#include "xq_paths.h"

int sd_xq_path_note_response(sd_xq_path_state *path, uint64_t now_ns) {
    if (path == NULL || now_ns == 0u)
        return -1;
    path->last_response_at_ns = now_ns;
    return 0;
}

int sd_xq_paths_plan(const sd_xq_path_state *paths,
                     size_t configured_path_count,
                     uint64_t write_count,
                     uint64_t now_ns,
                     size_t *active_indices,
                     size_t active_capacity,
                     size_t *active_count,
                     sd_xq_path_plan *plan) {
    size_t i;
    size_t count = 0u;

    if (paths == NULL || configured_path_count == 0u ||
        write_count == 0u || active_indices == NULL ||
        active_count == NULL || plan == NULL ||
        active_capacity < configured_path_count)
        return -1;

    for (i = 0u; i < configured_path_count; ++i) {
        uint64_t last_response = paths[i].last_response_at_ns;

        if (last_response == 0u || now_ns < last_response)
            continue;
        if (now_ns - last_response <= SD_XQ_PATH_RECENT_WINDOW_NS)
            active_indices[count++] = i;
    }

    plan->configured_path_count = configured_path_count;
    plan->active_path_count = count;
    *active_count = count;

    if (count == 0u ||
        ((write_count - 1u) % SD_XQ_PATH_FANOUT_PERIOD) == 0u) {
        plan->mode = SD_XQ_PATH_SEND_FANOUT;
        plan->start_offset = 0u;
        return 0;
    }

    plan->mode = SD_XQ_PATH_SEND_ONE;
    plan->start_offset = (size_t)((write_count - 1u) % (uint64_t)count);
    return 0;
}

int sd_xq_paths_attempt_index(const size_t *active_indices,
                              size_t active_count,
                              size_t start_offset,
                              size_t attempt_number,
                              size_t *path_index) {
    size_t offset;

    if (active_indices == NULL || active_count == 0u ||
        start_offset >= active_count || path_index == NULL)
        return -1;

    offset = (start_offset + (attempt_number % active_count)) % active_count;
    *path_index = active_indices[offset];
    return 0;
}
