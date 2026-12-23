#define _POSIX_C_SOURCE 200809L
#include "autosc_calibration.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define AUTOSC_CACHE_FILE_MAX 16384u
#define AUTOSC_CACHE_MAGIC "AUTOSC-CALIBRATION-CACHE\t1\n"
#define AUTOSC_CACHE_VERSION_LINE "AUTOSC-CALIBRATION-CACHE\t1"

static int qtype_allowed(uint16_t qtype, const uint16_t *allowed,
                         size_t allowed_count) {
    size_t i;
    if (!allowed || allowed_count == 0) return 0;
    for (i = 0; i < allowed_count; ++i)
        if (allowed[i] == qtype) return 1;
    return 0;
}

int autosc_calibration_qtype_supported(uint16_t qtype) {
    switch (qtype) {
    case 1: case 28: case 37: case 44:
    case 52: case 61: case 64: case 65:
        return 1;
    default:
        return 0;
    }
}

void autosc_score_policy_default(autosc_score_policy *policy) {
    if (!policy) return;
    policy->min_samples = 3u;
    policy->min_success_permille = 800u;
    policy->max_truncated_permille = 250u;
    policy->max_malformed_permille = 50u;
    policy->target_p95_ms = 250u;
    policy->weight_reliability = 3500u;
    policy->weight_goodput = 4000u;
    policy->weight_latency = 1500u;
    policy->weight_retransmission = 500u;
    policy->weight_integrity = 500u;
}

int autosc_candidate_init(autosc_candidate_stats *stats, uint16_t qtype,
                          uint16_t edns_udp_size, uint16_t qname_wire_len) {
    if (!stats || !autosc_calibration_qtype_supported(qtype) ||
        edns_udp_size < AUTOSC_CAL_EDNS_MIN ||
        edns_udp_size > AUTOSC_CAL_EDNS_MAX ||
        qname_wire_len == 0 || qname_wire_len > AUTOSC_CAL_QNAME_MAX)
        return -1;
    memset(stats, 0, sizeof(*stats));
    stats->qtype = qtype;
    stats->edns_udp_size = edns_udp_size;
    stats->qname_wire_len = qname_wire_len;
    return 0;
}

static int add_u64(uint64_t *value, uint64_t add) {
    if (!value || UINT64_MAX - *value < add) return -1;
    *value += add;
    return 0;
}

static int add_u32(uint32_t *value, uint32_t add) {
    if (!value || UINT32_MAX - *value < add) return -1;
    *value += add;
    return 0;
}

static int candidate_stats_consistent(const autosc_candidate_stats *stats) {
    uint64_t outcome_count;
    size_t i;

    if (!stats || !autosc_calibration_qtype_supported(stats->qtype) ||
        stats->edns_udp_size < AUTOSC_CAL_EDNS_MIN ||
        stats->edns_udp_size > AUTOSC_CAL_EDNS_MAX ||
        stats->qname_wire_len == 0 ||
        stats->qname_wire_len > AUTOSC_CAL_QNAME_MAX ||
        stats->attempts > AUTOSC_CAL_MAX_SAMPLES ||
        stats->successes > stats->attempts ||
        stats->timeouts > stats->attempts ||
        stats->truncations > stats->attempts ||
        stats->malformed > stats->attempts ||
        stats->latency_count > AUTOSC_CAL_MAX_SAMPLES ||
        stats->latency_count != stats->successes ||
        stats->retransmissions > stats->packets_sent ||
        stats->max_response_bytes > stats->edns_udp_size)
        return 0;

    /* Widen before adding: externally supplied counters must not wrap at 32 bits. */
    outcome_count = (uint64_t)stats->successes +
                    (uint64_t)stats->timeouts +
                    (uint64_t)stats->truncations +
                    (uint64_t)stats->malformed;
    if (outcome_count != stats->attempts) return 0;

    if (stats->successes == 0) {
        if (stats->max_response_bytes != 0 ||
            stats->decoded_payload_bytes_total != 0 ||
            stats->elapsed_ms_total != 0)
            return 0;
    } else if (stats->max_response_bytes == 0 ||
               stats->decoded_payload_bytes_total == 0 ||
               stats->elapsed_ms_total == 0) {
        return 0;
    }

    for (i = 0; i < stats->latency_count; ++i)
        if (stats->latency_ms[i] == 0) return 0;

    return 1;
}

int autosc_candidate_record(autosc_candidate_stats *stats,
                            autosc_probe_outcome outcome,
                            uint64_t latency_ms,
                            uint64_t response_bytes,
                            uint64_t decoded_payload_bytes,
                            uint64_t elapsed_ms,
                            uint32_t retransmissions,
                            uint32_t packets_sent,
                            uint64_t measured_at_unix) {
    autosc_candidate_stats updated;

    if (!candidate_stats_consistent(stats) ||
        stats->attempts >= AUTOSC_CAL_MAX_SAMPLES)
        return -1;

    /* Apply an observation to a private copy so rejected input cannot leave
     * counters, totals or latency samples partially updated. */
    updated = *stats;
    if (add_u32(&updated.retransmissions, retransmissions) != 0 ||
        add_u32(&updated.packets_sent, packets_sent) != 0 ||
        updated.retransmissions > updated.packets_sent)
        return -1;

    switch (outcome) {
    case AUTOSC_PROBE_SUCCESS:
        if (latency_ms == 0 || response_bytes == 0 ||
            decoded_payload_bytes == 0 || elapsed_ms == 0 ||
            packets_sent == 0 ||
            updated.latency_count >= AUTOSC_CAL_MAX_SAMPLES ||
            add_u64(&updated.decoded_payload_bytes_total,
                    decoded_payload_bytes) != 0 ||
            add_u64(&updated.elapsed_ms_total, elapsed_ms) != 0)
            return -1;
        updated.latency_ms[updated.latency_count++] = latency_ms;
        if (response_bytes > updated.max_response_bytes)
            updated.max_response_bytes = response_bytes;
        if (add_u32(&updated.successes, 1u) != 0) return -1;
        break;
    case AUTOSC_PROBE_TIMEOUT:
        if (add_u32(&updated.timeouts, 1u) != 0) return -1;
        break;
    case AUTOSC_PROBE_TRUNCATED:
        if (add_u32(&updated.truncations, 1u) != 0) return -1;
        break;
    case AUTOSC_PROBE_MALFORMED:
        if (add_u32(&updated.malformed, 1u) != 0) return -1;
        break;
    default:
        return -1;
    }
    if (add_u32(&updated.attempts, 1u) != 0) return -1;
    if (measured_at_unix > updated.measured_at_unix)
        updated.measured_at_unix = measured_at_unix;

    *stats = updated;
    return 0;
}
static void sort_u64(uint64_t *values, size_t count) {
    size_t i;
    for (i = 1; i < count; ++i) {
        uint64_t value = values[i];
        size_t j = i;
        while (j > 0 && values[j - 1u] > value) {
            values[j] = values[j - 1u];
            --j;
        }
        values[j] = value;
    }
}

static uint64_t percentile(const uint64_t *values, size_t count,
                           unsigned percentile_value) {
    uint64_t sorted[AUTOSC_CAL_MAX_SAMPLES];
    size_t rank, i;
    if (!values || count == 0 || count > AUTOSC_CAL_MAX_SAMPLES) return 0;
    memcpy(sorted, values, count * sizeof(sorted[0]));
    sort_u64(sorted, count);
    rank = ((size_t)percentile_value * count + 99u) / 100u;
    if (rank == 0) rank = 1;
    if (rank > count) rank = count;
    i = rank - 1u;
    return sorted[i];
}

static int policy_valid(const autosc_score_policy *p) {
    unsigned sum;
    if (!p || p->min_samples == 0 ||
        p->min_samples > AUTOSC_CAL_MAX_SAMPLES ||
        p->min_success_permille > 1000u ||
        p->max_truncated_permille > 1000u ||
        p->max_malformed_permille > 1000u ||
        p->target_p95_ms == 0 || p->target_p95_ms > 86400000u)
        return 0;
    sum = (unsigned)p->weight_reliability + p->weight_goodput +
          p->weight_latency + p->weight_retransmission + p->weight_integrity;
    return sum == 10000u;
}

typedef struct rank_work {
    autosc_ranked_candidate result;
    uint64_t goodput;
    uint32_t retransmissions;
    uint32_t packets_sent;
    uint32_t malformed;
} rank_work;

static int candidate_eligible(const autosc_candidate_stats *s,
                              const uint16_t *allowed, size_t allowed_count,
                              const autosc_score_policy *policy,
                              rank_work *work) {
    uint64_t success_pm, trunc_pm, malformed_pm, goodput;
    uint64_t latency_copy[AUTOSC_CAL_MAX_SAMPLES];
    size_t i;

    if (!candidate_stats_consistent(s) || !work ||
        !qtype_allowed(s->qtype, allowed, allowed_count) ||
        s->attempts < policy->min_samples ||
        s->successes < policy->min_samples ||
        s->successes == 0 || s->elapsed_ms_total == 0 ||
        s->decoded_payload_bytes_total == 0 || s->packets_sent == 0)
        return 0;

    success_pm = (uint64_t)s->successes * 1000u / s->attempts;
    trunc_pm = (uint64_t)s->truncations * 1000u / s->attempts;
    malformed_pm = (uint64_t)s->malformed * 1000u / s->attempts;
    if (success_pm < policy->min_success_permille ||
        trunc_pm > policy->max_truncated_permille ||
        malformed_pm > policy->max_malformed_permille)
        return 0;

    if (s->decoded_payload_bytes_total > UINT64_MAX / 1000u)
        goodput = UINT64_MAX;
    else
        goodput = s->decoded_payload_bytes_total * 1000u /
                  s->elapsed_ms_total;
    if (goodput == 0) return 0;

    memset(work, 0, sizeof(*work));
    work->goodput = goodput;
    work->retransmissions = s->retransmissions;
    work->packets_sent = s->packets_sent;
    work->malformed = s->malformed;
    for (i = 0; i < s->latency_count; ++i)
        latency_copy[i] = s->latency_ms[i];

    work->result.qtype = s->qtype;
    work->result.edns_udp_size = s->edns_udp_size;
    work->result.qname_wire_len = s->qname_wire_len;
    work->result.successes = s->successes;
    work->result.attempts = s->attempts;
    work->result.p50_latency_ms =
        percentile(latency_copy, s->latency_count, 50u);
    work->result.p95_latency_ms =
        percentile(latency_copy, s->latency_count, 95u);
    work->result.goodput_bytes_per_sec = goodput;
    work->result.max_response_bytes = s->max_response_bytes;
    work->result.measured_at_unix = s->measured_at_unix;
    return 1;
}

static int rank_compare(const void *left, const void *right) {
    const autosc_ranked_candidate *a = left;
    const autosc_ranked_candidate *b = right;
    if (a->score_basis_points != b->score_basis_points)
        return a->score_basis_points > b->score_basis_points ? -1 : 1;
    if (a->goodput_bytes_per_sec != b->goodput_bytes_per_sec)
        return a->goodput_bytes_per_sec > b->goodput_bytes_per_sec ? -1 : 1;
    if (a->p95_latency_ms != b->p95_latency_ms)
        return a->p95_latency_ms < b->p95_latency_ms ? -1 : 1;
    if (a->qtype != b->qtype) return a->qtype < b->qtype ? -1 : 1;
    if (a->edns_udp_size != b->edns_udp_size)
        return a->edns_udp_size < b->edns_udp_size ? -1 : 1;
    return 0;
}

int autosc_calibration_rank(const autosc_candidate_stats *candidates,
                            size_t candidate_count,
                            const uint16_t *allowed_qtypes,
                            size_t allowed_count,
                            const autosc_score_policy *policy,
                            autosc_ranked_candidate *out,
                            size_t out_capacity,
                            size_t *out_count) {
    rank_work work[AUTOSC_CAL_MAX_PROBES];
    autosc_ranked_candidate ranked[AUTOSC_CAL_MAX_PROBES];
    size_t work_count = 0, i, copy_count;
    uint64_t max_goodput = 0;

    if (!out_count || !policy_valid(policy) ||
        (!candidates && candidate_count) ||
        candidate_count > AUTOSC_CAL_MAX_PROBES ||
        !allowed_qtypes || allowed_count == 0 ||
        allowed_count > AUTOSC_CAL_MAX_QTYPES ||
        (!out && out_capacity))
        return -1;
    *out_count = 0;
    for (i = 0; i < allowed_count; ++i) {
        size_t j;
        if (!autosc_calibration_qtype_supported(allowed_qtypes[i])) return -1;
        for (j = 0; j < i; ++j)
            if (allowed_qtypes[j] == allowed_qtypes[i]) return -1;
    }
    for (i = 0; i < candidate_count; ++i) {
        rank_work item;
        if (candidate_eligible(&candidates[i], allowed_qtypes, allowed_count,
                               policy, &item)) {
            work[work_count++] = item;
            if (item.goodput > max_goodput) max_goodput = item.goodput;
        }
    }
    if (max_goodput == 0) return 0;

    for (i = 0; i < work_count; ++i) {
        const autosc_ranked_candidate *base = &work[i].result;
        uint64_t reliability = (uint64_t)base->successes * 10000u /
                               base->attempts;
        uint64_t throughput = work[i].goodput >= max_goodput ? 10000u :
            (uint64_t)(((long double)work[i].goodput * 10000.0L) /
                       (long double)max_goodput);
        uint64_t latency;
        if (base->p95_latency_ms >
            UINT64_MAX - (uint64_t)policy->target_p95_ms) {
            /* Treat an unrepresentably large latency as the worst score;
             * do not let unsigned denominator wrap boost the candidate. */
            latency = 0;
        } else {
            latency = (uint64_t)policy->target_p95_ms * 10000u /
                      ((uint64_t)policy->target_p95_ms +
                       base->p95_latency_ms);
        }
        uint64_t retransmission;
        uint64_t integrity = (uint64_t)(base->attempts - work[i].malformed) *
                             10000u / base->attempts;
        uint64_t weighted;

        if (throughput > 10000u) throughput = 10000u;
        if (work[i].packets_sent == 0 ||
            work[i].retransmissions >= work[i].packets_sent) {
            retransmission = 0;
        } else {
            retransmission =
                (uint64_t)(work[i].packets_sent - work[i].retransmissions) *
                10000u / work[i].packets_sent;
        }
        weighted = reliability * policy->weight_reliability +
                   throughput * policy->weight_goodput +
                   latency * policy->weight_latency +
                   retransmission * policy->weight_retransmission +
                   integrity * policy->weight_integrity;
        ranked[i] = *base;
        ranked[i].score_basis_points = (uint32_t)(weighted / 10000u);
    }
    qsort(ranked, work_count, sizeof(ranked[0]), rank_compare);
    {
        autosc_ranked_candidate best_per_qtype[AUTOSC_CAL_MAX_QTYPES];
        size_t unique_count = 0;
        for (i = 0; i < work_count; ++i) {
            size_t j;
            int seen = 0;
            for (j = 0; j < unique_count; ++j) {
                if (best_per_qtype[j].qtype == ranked[i].qtype) {
                    seen = 1;
                    break;
                }
            }
            if (!seen && unique_count < AUTOSC_CAL_MAX_QTYPES)
                best_per_qtype[unique_count++] = ranked[i];
        }
        copy_count = unique_count < out_capacity ? unique_count : out_capacity;
        if (copy_count)
            memcpy(out, best_per_qtype, copy_count * sizeof(best_per_qtype[0]));
    }
    *out_count = copy_count;
    return 0;
}

int autosc_probe_plan_init(autosc_probe_plan *plan,
                           const uint16_t *qtypes, size_t qtype_count,
                           const uint16_t *edns_sizes, size_t edns_count,
                           const uint16_t *qname_sizes, size_t qname_count,
                           size_t max_probes) {
    size_t i, j, k, total;
    if (!plan || !qtypes || !edns_sizes || !qname_sizes ||
        qtype_count == 0 || qtype_count > AUTOSC_CAL_MAX_QTYPES ||
        edns_count == 0 || edns_count > 8u ||
        qname_count == 0 || qname_count > 8u ||
        max_probes == 0 || max_probes > AUTOSC_CAL_MAX_PROBES)
        return -1;
    if (qtype_count > max_probes / edns_count) return -1;
    total = qtype_count * edns_count;
    if (total > max_probes / qname_count) return -1;
    total *= qname_count;
    if (total > AUTOSC_CAL_MAX_PROBES) return -1;

    memset(plan, 0, sizeof(*plan));
    for (i = 0; i < qtype_count; ++i) {
        if (!autosc_calibration_qtype_supported(qtypes[i])) return -1;
        for (j = 0; j < i; ++j)
            if (qtypes[j] == qtypes[i]) return -1;
    }
    for (i = 0; i < edns_count; ++i) {
        if (edns_sizes[i] < AUTOSC_CAL_EDNS_MIN ||
            edns_sizes[i] > AUTOSC_CAL_EDNS_MAX ||
            (i && edns_sizes[i] <= edns_sizes[i - 1u]))
            return -1;
    }
    for (i = 0; i < qname_count; ++i) {
        if (qname_sizes[i] == 0 || qname_sizes[i] > AUTOSC_CAL_QNAME_MAX ||
            (i && qname_sizes[i] <= qname_sizes[i - 1u]))
            return -1;
    }
    for (i = 0; i < qtype_count; ++i)
        for (j = 0; j < edns_count; ++j)
            for (k = 0; k < qname_count; ++k) {
                autosc_probe_spec *spec = &plan->probes[plan->count++];
                spec->qtype = qtypes[i];
                spec->edns_udp_size = edns_sizes[j];
                spec->qname_wire_len = qname_sizes[k];
            }
    return 0;
}

int autosc_probe_plan_next(autosc_probe_plan *plan, autosc_probe_spec *out) {
    if (!plan || !out) return -1;
    if (plan->cursor >= plan->count) return 0;
    *out = plan->probes[plan->cursor++];
    return 1;
}

static int cache_ranked_valid(const autosc_ranked_candidate *r);

int autosc_selector_init(autosc_selector *selector,
                         const autosc_ranked_candidate *ranked,
                         size_t ranked_count, uint32_t expected_kcp_conv) {
    size_t i, j;
    if (!selector || !ranked || ranked_count == 0 ||
        ranked_count > AUTOSC_CAL_MAX_PROBES || expected_kcp_conv == 0)
        return -1;
    memset(selector, 0, sizeof(*selector));
    for (i = 0; i < ranked_count; ++i) {
        autosc_probe_spec probe;
        int duplicate = 0;
        if (!cache_ranked_valid(&ranked[i])) return -1;
        probe.qtype = ranked[i].qtype;
        probe.edns_udp_size = ranked[i].edns_udp_size;
        probe.qname_wire_len = ranked[i].qname_wire_len;
        for (j = 0; j < selector->count; ++j) {
            if (selector->probes[j].qtype == probe.qtype) {
                duplicate = 1;
                break;
            }
        }
        /* Ranking is descending; keep only the highest-scoring configuration
         * for each QTYPE while preserving the original ranked order. */
        if (duplicate) continue;
        if (selector->count >= AUTOSC_CAL_MAX_QTYPES) return -1;
        selector->probes[selector->count++] = probe;
    }
    if (selector->count == 0) return -1;
    selector->expected_kcp_conv = expected_kcp_conv;
    selector->generation = 1u;
    selector->state = AUTOSC_SELECTOR_PROBING;
    return 0;
}

int autosc_selector_next_probe(autosc_selector *selector,
                               autosc_probe_spec *probe) {
    if (!selector || !probe) return -1;
    if (selector->state == AUTOSC_SELECTOR_LOCKED ||
        selector->cursor >= selector->count)
        return 0;
    selector->current_probe = selector->probes[selector->cursor++];
    *probe = selector->current_probe;
    return 1;
}

int autosc_selector_lock_on_matching_push(autosc_selector *selector,
                                          uint16_t qtype,
                                          uint32_t observed_kcp_conv,
                                          int packet_validated) {
    if (!selector || qtype == 0 || !packet_validated ||
        observed_kcp_conv == 0 ||
        observed_kcp_conv != selector->expected_kcp_conv)
        return -1;
    if (selector->state == AUTOSC_SELECTOR_LOCKED)
        return selector->active_probe.qtype == qtype ? 0 : -1;
    if (selector->state != AUTOSC_SELECTOR_PROBING ||
        selector->current_probe.qtype != qtype)
        return -1;
    selector->active_probe = selector->current_probe;
    selector->state = AUTOSC_SELECTOR_LOCKED;
    return 0;
}

int autosc_selector_session_failed(autosc_selector *selector) {
    if (!selector || selector->state != AUTOSC_SELECTOR_LOCKED ||
        selector->active_probe.qtype == 0 ||
        selector->generation == UINT32_MAX)
        return -1;
    memset(&selector->active_probe, 0, sizeof(selector->active_probe));
    memset(&selector->current_probe, 0, sizeof(selector->current_probe));
    selector->state = AUTOSC_SELECTOR_PROBING;
    selector->generation++;
    return 0;
}

uint16_t autosc_selector_active_qtype(const autosc_selector *selector) {
    if (!selector || selector->state != AUTOSC_SELECTOR_LOCKED) return 0;
    return selector->active_probe.qtype;
}

int autosc_selector_active_probe(const autosc_selector *selector,
                                 autosc_probe_spec *probe) {
    if (!selector || !probe ||
        selector->state != AUTOSC_SELECTOR_LOCKED ||
        selector->active_probe.qtype == 0)
        return -1;
    *probe = selector->active_probe;
    return 0;
}

static int safe_key_field(const char *s, size_t cap) {
    size_t i, len;
    if (!s) return 0;
    len = strlen(s);
    if (len == 0 || len >= cap) return 0;
    for (i = 0; i < len; ++i)
        if (s[i] == '\t' || s[i] == '\n' || s[i] == '\r') return 0;
    return 1;
}

static int cache_key_valid(const autosc_profile_key *key) {
    return key &&
        safe_key_field(key->profile_id, sizeof(key->profile_id)) &&
        safe_key_field(key->resolver, sizeof(key->resolver)) &&
        safe_key_field(key->domain, sizeof(key->domain)) &&
        safe_key_field(key->protocol, sizeof(key->protocol));
}

static uint64_t fnv1a64(const char *data, size_t len) {
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t i;
    for (i = 0; i < len; ++i) {
        hash ^= (uint8_t)data[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static int appendf(char *buffer, size_t capacity, size_t *used,
                   const char *format, ...) {
    va_list args;
    int written;
    if (!buffer || !used || *used >= capacity) return -1;
    va_start(args, format);
    written = vsnprintf(buffer + *used, capacity - *used, format, args);
    va_end(args);
    if (written < 0 || (size_t)written >= capacity - *used) return -1;
    *used += (size_t)written;
    return 0;
}

static int write_all(int fd, const char *data, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, data + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int cache_ranked_valid(const autosc_ranked_candidate *r) {
    return r && autosc_calibration_qtype_supported(r->qtype) &&
        r->edns_udp_size >= AUTOSC_CAL_EDNS_MIN &&
        r->edns_udp_size <= AUTOSC_CAL_EDNS_MAX &&
        r->qname_wire_len > 0 &&
        r->qname_wire_len <= AUTOSC_CAL_QNAME_MAX &&
        r->score_basis_points <= 10000u &&
        r->attempts > 0 && r->successes <= r->attempts;
}

int autosc_profile_cache_save(const char *path,
                              const autosc_profile_key *key,
                              const autosc_ranked_candidate *ranked,
                              size_t ranked_count,
                              uint64_t now_unix,
                              uint64_t ttl_seconds) {
    char buffer[AUTOSC_CACHE_FILE_MAX];
    char *temp_path = NULL;
    size_t used = 0, i, path_len;
    uint64_t checksum;
    int fd = -1, saved_errno = 0;

    if (!path || !*path || !cache_key_valid(key) ||
        (!ranked && ranked_count) ||
        ranked_count == 0 || ranked_count > AUTOSC_CACHE_MAX_RESULTS ||
        ttl_seconds == 0 || UINT64_MAX - now_unix < ttl_seconds)
        return -1;
    if (appendf(buffer, sizeof(buffer), &used, "%s", AUTOSC_CACHE_MAGIC) != 0 ||
        appendf(buffer, sizeof(buffer), &used,
                "P\t%s\t%s\t%s\t%s\t%llu\t%llu\n",
                key->profile_id, key->resolver, key->domain, key->protocol,
                (unsigned long long)now_unix,
                (unsigned long long)(now_unix + ttl_seconds)) != 0)
        return -1;
    for (i = 0; i < ranked_count; ++i) {
        size_t j;
        if (!cache_ranked_valid(&ranked[i])) return -1;
        for (j = 0; j < i; ++j)
            if (ranked[j].qtype == ranked[i].qtype) return -1;
        if (appendf(buffer, sizeof(buffer), &used,
                    "R\t%u\t%u\t%u\t%u\t%llu\t%llu\t%llu\t%u\t%u\t%llu\t%llu\n",
                    (unsigned)ranked[i].qtype,
                    (unsigned)ranked[i].edns_udp_size,
                    (unsigned)ranked[i].qname_wire_len,
                    (unsigned)ranked[i].score_basis_points,
                    (unsigned long long)ranked[i].p50_latency_ms,
                    (unsigned long long)ranked[i].p95_latency_ms,
                    (unsigned long long)ranked[i].goodput_bytes_per_sec,
                    (unsigned)ranked[i].successes,
                    (unsigned)ranked[i].attempts,
                    (unsigned long long)ranked[i].max_response_bytes,
                    (unsigned long long)ranked[i].measured_at_unix) != 0)
            return -1;
    }
    checksum = fnv1a64(buffer, used);
    if (appendf(buffer, sizeof(buffer), &used,
                "C\t%016llx\n", (unsigned long long)checksum) != 0)
        return -1;

    path_len = strlen(path);
    if (path_len > SIZE_MAX - 16u) return -1;
    temp_path = malloc(path_len + 16u);
    if (!temp_path) return -1;
    if (snprintf(temp_path, path_len + 16u, "%s.tmp.XXXXXX", path) < 0) {
        free(temp_path);
        return -1;
    }
    fd = mkstemp(temp_path);
    if (fd < 0) goto fail;
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0 ||
        write_all(fd, buffer, used) != 0 || fsync(fd) != 0)
        goto fail;
    if (close(fd) != 0) {
        fd = -1;
        goto fail;
    }
    fd = -1;
    if (rename(temp_path, path) != 0) goto fail;
    free(temp_path);
    return 0;

fail:
    saved_errno = errno;
    if (fd >= 0) close(fd);
    if (temp_path) {
        unlink(temp_path);
        free(temp_path);
    }
    errno = saved_errno;
    return -1;
}

static int parse_u64(const char *s, uint64_t *value) {
    char *end = NULL;
    unsigned long long parsed;
    if (!s || !*s || !value || *s == '-') return -1;
    errno = 0;
    parsed = strtoull(s, &end, 10);
    if (errno || !end || *end != '\0') return -1;
    *value = (uint64_t)parsed;
    return 0;
}

static size_t split_tabs(char *line, char **fields, size_t cap) {
    size_t count = 0;
    char *p = line;
    if (!line || !fields || cap == 0) return 0;
    while (count < cap) {
        fields[count++] = p;
        p = strchr(p, '\t');
        if (!p) return count;
        *p++ = '\0';
    }
    return strchr(p, '\t') ? cap + 1u : cap;
}

static int parse_ranked_line(char *line, autosc_ranked_candidate *r) {
    char *fields[12];
    uint64_t values[11];
    size_t i;
    if (!line || !r || split_tabs(line, fields, 12u) != 12u ||
        strcmp(fields[0], "R") != 0)
        return -1;
    for (i = 0; i < 11u; ++i)
        if (parse_u64(fields[i + 1u], &values[i]) != 0) return -1;
    if (values[0] > UINT16_MAX || values[1] > UINT16_MAX ||
        values[2] > UINT16_MAX || values[3] > 10000u ||
        values[7] > UINT32_MAX || values[8] > UINT32_MAX)
        return -1;
    memset(r, 0, sizeof(*r));
    r->qtype = (uint16_t)values[0];
    r->edns_udp_size = (uint16_t)values[1];
    r->qname_wire_len = (uint16_t)values[2];
    r->score_basis_points = (uint32_t)values[3];
    r->p50_latency_ms = values[4];
    r->p95_latency_ms = values[5];
    r->goodput_bytes_per_sec = values[6];
    r->successes = (uint32_t)values[7];
    r->attempts = (uint32_t)values[8];
    r->max_response_bytes = values[9];
    r->measured_at_unix = values[10];
    return cache_ranked_valid(r) ? 0 : -1;
}

int autosc_profile_cache_load(const char *path,
                              const autosc_profile_key *key,
                              uint64_t now_unix,
                              autosc_ranked_candidate *ranked,
                              size_t ranked_capacity,
                              size_t *ranked_count,
                              uint64_t *expires_at_unix) {
    char buffer[AUTOSC_CACHE_FILE_MAX];
    autosc_ranked_candidate loaded[AUTOSC_CACHE_MAX_RESULTS];
    char *checksum_line, *saveptr = NULL, *line, *fields[8];
    size_t bytes, line_count = 0, count = 0, i;
    uint64_t stored_checksum, created_at, expires_at;
    FILE *file;

    if (!path || !*path || !cache_key_valid(key) || !ranked_count ||
        !expires_at_unix || (!ranked && ranked_capacity))
        return -1;
    *ranked_count = 0;
    *expires_at_unix = 0;
    file = fopen(path, "rb");
    if (!file) return errno == ENOENT ? 1 : -1;
    bytes = fread(buffer, 1u, sizeof(buffer) - 1u, file);
    if (ferror(file) || (!feof(file) && bytes == sizeof(buffer) - 1u)) {
        fclose(file);
        return -1;
    }
    if (fclose(file) != 0) return -1;
    if (bytes == 0) return -1;
    buffer[bytes] = '\0';
    if (memchr(buffer, '\0', bytes) != NULL) return -1;

    checksum_line = strstr(buffer, "C\t");
    if (!checksum_line ||
        (checksum_line != buffer && checksum_line[-1] != '\n'))
        return -1;
    {
        char hex[17];
        char *end;
        unsigned long long parsed;
        if (strlen(checksum_line) != 19u ||
            checksum_line[18] != '\n' || checksum_line[19] != '\0')
            return -1;
        memcpy(hex, checksum_line + 2, 16u);
        hex[16] = '\0';
        errno = 0;
        parsed = strtoull(hex, &end, 16);
        if (errno || !end || *end != '\0') return -1;
        stored_checksum = (uint64_t)parsed;
    }
    if (fnv1a64(buffer, (size_t)(checksum_line - buffer)) != stored_checksum)
        return -1;
    *checksum_line = '\0';

    line = strtok_r(buffer, "\n", &saveptr);
    if (!line || strcmp(line, AUTOSC_CACHE_VERSION_LINE) != 0) return -1;
    line_count++;
    line = strtok_r(NULL, "\n", &saveptr);
    if (!line || split_tabs(line, fields, 8u) != 7u ||
        strcmp(fields[0], "P") != 0 ||
        !safe_key_field(fields[1], sizeof(key->profile_id)) ||
        !safe_key_field(fields[2], sizeof(key->resolver)) ||
        !safe_key_field(fields[3], sizeof(key->domain)) ||
        !safe_key_field(fields[4], sizeof(key->protocol)) ||
        parse_u64(fields[5], &created_at) != 0 ||
        parse_u64(fields[6], &expires_at) != 0 ||
        expires_at <= created_at)
        return -1;
    line_count++;

    if (strcmp(fields[1], key->profile_id) != 0 ||
        strcmp(fields[2], key->resolver) != 0 ||
        strcmp(fields[3], key->domain) != 0 ||
        strcmp(fields[4], key->protocol) != 0 ||
        now_unix < created_at || now_unix >= expires_at)
        return 1;

    while ((line = strtok_r(NULL, "\n", &saveptr)) != NULL) {
        autosc_ranked_candidate item;
        if (count >= AUTOSC_CACHE_MAX_RESULTS ||
            parse_ranked_line(line, &item) != 0)
            return -1;
        for (i = 0; i < count; ++i)
            if (loaded[i].qtype == item.qtype) return -1;
        if (count >= ranked_capacity) return -1;
        loaded[count++] = item;
        line_count++;
    }
    if (line_count < 3u || count == 0) return -1;
    memcpy(ranked, loaded, count * sizeof(loaded[0]));
    *ranked_count = count;
    *expires_at_unix = expires_at;
    return 0;
}
