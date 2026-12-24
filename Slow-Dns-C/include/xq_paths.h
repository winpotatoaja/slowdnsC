#ifndef SLOWDNS_XQ_PATHS_H
#define SLOWDNS_XQ_PATHS_H

#include <stddef.h>
#include <stdint.h>

/* Recovered from multiUDPConn.WriteTo: a path is preferred for 15 seconds
 * after its latest received datagram. */
#define SD_XQ_PATH_RECENT_WINDOW_NS UINT64_C(15000000000)
#define SD_XQ_PATH_FANOUT_PERIOD 16u

typedef struct sd_xq_path_state {
    uint64_t last_response_at_ns;
} sd_xq_path_state;

typedef enum sd_xq_path_send_mode {
    SD_XQ_PATH_SEND_FANOUT = 1,
    SD_XQ_PATH_SEND_ONE = 2
} sd_xq_path_send_mode;

typedef struct sd_xq_path_plan {
    sd_xq_path_send_mode mode;
    size_t configured_path_count;
    size_t active_path_count;
    size_t start_offset;
} sd_xq_path_plan;

/* Record a datagram received on this persistent UDP path. */
int sd_xq_path_note_response(sd_xq_path_state *path, uint64_t now_ns);

/*
 * Build one WriteTo dispatch plan.
 *
 * write_count is 1-based and counts calls to WriteTo. A path is active only
 * when it has received a response and that response is no more than 15 s old.
 * Active paths retain their original configured order.
 *
 * FANOUT means the caller writes to every configured path when there are no
 * active paths, or on calls 1, 17, 33, ... . ONE means the caller starts at
 * start_offset in active_indices and wraps around, trying the next path after
 * a write error.
 *
 * active_indices must hold at least configured_path_count elements. The
 * function returns 0 on success or -1 on invalid arguments/capacity.
 */
int sd_xq_paths_plan(const sd_xq_path_state *paths,
                     size_t configured_path_count,
                     uint64_t write_count,
                     uint64_t now_ns,
                     size_t *active_indices,
                     size_t active_capacity,
                     size_t *active_count,
                     sd_xq_path_plan *plan);

/* Resolve one fallback attempt to its configured path index. */
int sd_xq_paths_attempt_index(const size_t *active_indices,
                              size_t active_count,
                              size_t start_offset,
                              size_t attempt_number,
                              size_t *path_index);

#endif
