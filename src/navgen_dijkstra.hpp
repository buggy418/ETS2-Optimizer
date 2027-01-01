#pragma once
#include "common.hpp"
#include "navcache.hpp"

namespace ets2opt {
struct FastNavWorkerPool {
    void (*fn_submit)(void* pool, void* task) = &pool_submit;
    void* fn1 = nullptr;
    void* fn2 = nullptr;
    void (*fn_wait)(void* pool, void* task)   = &pool_wait;

    std::mutex mtx;
    std::condition_variable cv_work;
    std::condition_variable cv_done;
    std::deque<void*> queue;
    std::vector<std::thread> workers;
    bool running = false;
    uint32_t num_threads = 0;

    static void pool_submit(void* self_ptr, void* task) {
        auto* p = static_cast<FastNavWorkerPool*>(self_ptr);
        {
            std::lock_guard<std::mutex> lock(p->mtx);
            p->queue.push_back(task);
        }
        p->cv_work.notify_one();
    }

    static void pool_wait(void* self_ptr, void* task) {
        auto* p = static_cast<FastNavWorkerPool*>(self_ptr);
        auto* state = reinterpret_cast<std::atomic<int32_t>*>(static_cast<uint8_t*>(task) + 0x20);
        if (state->load(std::memory_order_acquire) >= 3) return;
        std::unique_lock<std::mutex> lock(p->mtx);
        p->cv_done.wait(lock, [&]() {
            return state->load(std::memory_order_acquire) >= 3 || !p->running;
        });
    }

    bool ensure_started() {
        std::lock_guard<std::mutex> lock(mtx);
        if (running) return true;
        fn_submit = &pool_submit;
        fn_wait   = &pool_wait;

        unsigned hw = std::thread::hardware_concurrency();
        if (hw < 4) hw = 4;
        if (hw > 32) hw = 32;
        num_threads = static_cast<uint32_t>(hw);
        running = true;
        workers.reserve(num_threads);

        for (uint32_t i = 0; i < num_threads; ++i) {
            workers.emplace_back([this]() {
                for (;;) {
                    void* task = nullptr;
                    {
                        std::unique_lock<std::mutex> lock(mtx);
                        cv_work.wait(lock, [&]() { return !queue.empty() || !running; });
                        if (!running && queue.empty()) return;
                        task = queue.front();
                        queue.pop_front();
                    }
                    if (task) {
                        using fn_run_t = void (*)(void*);
                        auto vtbl = *reinterpret_cast<void***>(task);
                        if (vtbl && vtbl[1]) {
                            reinterpret_cast<fn_run_t>(vtbl[1])(task);
                        }
                        auto* state = reinterpret_cast<std::atomic<int32_t>*>(
                            static_cast<uint8_t*>(task) + 0x20);
                        state->store(3, std::memory_order_release);
                        cv_done.notify_all();
                    }
                }
            });
        }
        log_msg(SCS_LOG_TYPE_message, "NavGenWorkerPool: started %u worker threads", num_threads);
        return true;
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lock(mtx);
            if (!running) return;
            running = false;
        }
        cv_work.notify_all();
        cv_done.notify_all();
        for (auto& t : workers) {
            if (t.joinable()) t.join();
        }
        workers.clear();
    }
};

FastNavWorkerPool g_fast_nav_pool;

void* detour_navgentask_ctor(void* self, void* p2, void* p3, uint32_t p4,
                             uint64_t p5, void* p6, void* p7) {
    void* res = g_hook_navtask_ctor.orig<fn_navgentask_ctor_t>()(self, p2, p3, p4, p5, p6, p7);
    if (res && g_in_navcache_generate.load(std::memory_order_acquire)) {
        if (g_fast_nav_pool.ensure_started()) {
            auto* t = static_cast<void**>(res);
            t[3] = &g_fast_nav_pool;
        }
    }
    return res;
}

void detour_routedata_gen(void* world, uint64_t p2) {
    const double t0 = now_ms();
    g_in_routedata_gen.store(true, std::memory_order_release);
    g_hook_routedata.orig<fn_routedata_gen_t>()(world, p2);
    g_in_routedata_gen.store(false, std::memory_order_release);
    log_msg(SCS_LOG_TYPE_message, "RouteDataGen: %.1f ms (all-core pool, cap=31)", now_ms() - t0);
}

void** detour_routetask_ctor(void* world, void** out_task, uint8_t p3, uint8_t p4,
                             void* p5, void* p6, void* p7) {
    void** res = g_hook_routetask.orig<fn_routetask_ctor_t>()(world, out_task, p3, p4, p5, p6, p7);
    if (res && *res && g_in_routedata_gen.load(std::memory_order_acquire)) {
        if (g_fast_nav_pool.ensure_started()) {
            static_cast<void**>(*res)[3] = &g_fast_nav_pool;
        }
    }
    return res;
}

struct DijkstraNode40 {
    void*    vtable;
    uint64_t heap_idx;
    float    dist;
    uint32_t edge_id;
    uint32_t extra;
    uint32_t pad;
    void*    prev_ptr;
};
static_assert(sizeof(DijkstraNode40) == 40, "DijkstraNode40 must be 40 bytes");

struct HeapEntry {
    float d;
    uint32_t u;
};

struct NodeAcc32 {
    float    total_dist;
    float    total_time;
    float    ferry_dist;
    float    ferry_time;
    int32_t  ferry_cost;
    uint32_t ferry_count;
};
static_assert(sizeof(NodeAcc32) == 24, "NodeAcc32 must be 24 bytes");

struct ParentInfo8 {
    uint32_t u;
    uint32_t edge_idx;
};
static_assert(sizeof(ParentInfo8) == 8, "ParentInfo8 must be 8 bytes");

struct RadixItem {
    uint32_t key;
    uint32_t u;
};

struct RadixHeap32 {
    uint32_t last_key = 0;
    uint32_t count    = 0;
    uint32_t non_empty_mask = 0;
    std::vector<RadixItem> buckets[33];

    static inline uint32_t bucket_of(uint32_t key, uint32_t last) {
        const uint32_t diff = key ^ last;
        return diff ? static_cast<uint32_t>(32 - __builtin_clz(diff)) : 0u;
    }

    inline void clear() {
        last_key = 0;
        count = 0;
        non_empty_mask = 0;
        for (int b = 0; b < 33; ++b) buckets[b].clear();
    }

    inline bool empty() const { return count == 0; }

    inline void push(uint32_t key, uint32_t u) {
        const uint32_t b = bucket_of(key, last_key);
        buckets[b].push_back(RadixItem{key, u});
        if (b < 32) non_empty_mask |= (1u << b);
        ++count;
    }

    inline RadixItem pop() {
        if (buckets[0].empty()) {
            uint32_t b = 32;
            if (non_empty_mask != 0) {
                b = static_cast<uint32_t>(__builtin_ctz(non_empty_mask));
            }
            auto& src = buckets[b];
            uint32_t min_k = src[0].key;
            for (size_t i = 1; i < src.size(); ++i) {
                if (src[i].key < min_k) min_k = src[i].key;
            }
            last_key = min_k;
            for (const auto& it : src) {
                const uint32_t nb = bucket_of(it.key, last_key);
                buckets[nb].push_back(it);
                if (nb < 32) non_empty_mask |= (1u << nb);
            }
            src.clear();
            if (b < 32) non_empty_mask &= ~(1u << b);
        }
        const RadixItem top = buckets[0].back();
        buckets[0].pop_back();
        if (buckets[0].empty()) non_empty_mask &= ~1u;
        --count;
        return top;
    }
};

constexpr uint32_t kFltMaxKey = 0x7f7fffffu;

static inline uint32_t float_to_key(float f) {
    uint32_t k = 0;
    std::memcpy(&k, &f, 4);
    return k;
}

static inline float key_to_float(uint32_t k) {
    float f = 0.0f;
    std::memcpy(&f, &k, 4);
    return f;
}

struct NavResultEdge16;

struct FlatCostMap {
    static constexpr uint64_t kEmpty = ~0ULL;
    struct Slot {
        uint64_t key = kEmpty;
        uint16_t idx = 0;
    };
    std::vector<Slot> slots;
    std::vector<uint32_t> used;

    void init() {
        if (slots.empty()) {
            slots.assign(1024, Slot{});
            used.reserve(256);
        }
    }

    void clear() {
        for (uint32_t s : used) slots[s].key = kEmpty;
        used.clear();
    }

    void grow() {
        const size_t new_sz = slots.size() * 2;
        std::vector<Slot> ns(new_sz, Slot{});
        std::vector<uint32_t> nu;
        nu.reserve(used.size());
        const size_t mask = new_sz - 1;
        for (uint32_t old_s : used) {
            const Slot e = slots[old_s];
            size_t p = static_cast<size_t>(splitmix64(e.key)) & mask;
            while (ns[p].key != kEmpty) p = (p + 1) & mask;
            ns[p] = e;
            nu.push_back(static_cast<uint32_t>(p));
        }
        slots.swap(ns);
        used.swap(nu);
    }

    bool find(uint64_t key, uint16_t& out_idx) const {
        const size_t mask = slots.size() - 1;
        size_t p = static_cast<size_t>(splitmix64(key)) & mask;
        for (;;) {
            const Slot& s = slots[p];
            if (s.key == key) { out_idx = s.idx; return true; }
            if (s.key == kEmpty) return false;
            p = (p + 1) & mask;
        }
    }

    void insert(uint64_t key, uint16_t idx) {
        if (used.size() * 2 >= slots.size()) grow();
        const size_t mask = slots.size() - 1;
        size_t p = static_cast<size_t>(splitmix64(key)) & mask;
        while (slots[p].key != kEmpty) p = (p + 1) & mask;
        slots[p] = Slot{key, idx};
        used.push_back(static_cast<uint32_t>(p));
    }
};

struct DijkstraWorkspace {
    std::vector<uint32_t> dist_key;
    std::vector<ParentInfo8> parent;
    std::vector<uint32_t> touched;
    std::vector<uint32_t> settled;
    std::vector<NodeAcc32> acc;
    std::vector<NavResultEdge16> local_out;
    std::vector<NavResultEdge16> sort_tmp;
    FlatCostMap local_cost_map;
    RadixHeap32 rheap;

    void ensure(uint32_t n) {
        if (dist_key.size() < n) {
            dist_key.resize(n, kFltMaxKey);
            parent.resize(n);
            acc.resize(n);
            touched.reserve(n);
            settled.reserve(n);
            for (int b = 0; b < 33; ++b) rheap.buckets[b].reserve(1024);
        }
        local_cost_map.init();
    }
};

struct HotEdge8 {
    uint32_t v;
    float    ec;
};
static_assert(sizeof(HotEdge8) == 8, "HotEdge8 must be 8 bytes");

struct ColdEdge24 {
    float    dist;
    float    time;
    float    ferry_dist;
    float    ferry_time;
    int32_t  ferry_cost;
    uint32_t is_ferry;
};
static_assert(sizeof(ColdEdge24) == 24, "ColdEdge24 must be 24 bytes");

struct RoadCSR {
    const uint8_t* road_graph    = nullptr;
    const uint8_t* targets_ptr   = nullptr;
    uint64_t       targets_cnt   = 0;
    uint32_t       node_count    = 0;
    uint32_t       compact_count = 0;
    uint32_t       cost_mode     = 0;
    uint8_t        forbid_byte   = 0;
    void*          time_calc_obj = nullptr;
    uint32_t       time_calc_param4 = 0;
    std::vector<uint32_t> orig_to_compact;
    std::vector<uint32_t> row_off;
    std::vector<HotEdge8> hot_edges;
    std::vector<ColdEdge24> cold_edges;
};

struct TargetNodeCache {
    const uint8_t* road_graph  = nullptr;
    const uint8_t* targets_ptr = nullptr;
    uint64_t       targets_cnt = 0;
    std::vector<int32_t> node_pairs;
};

struct CompanyCompatCache {
    const uint8_t* targets_ptr   = nullptr;
    uint64_t       targets_cnt   = 0;
    const void*    all_comps_ptr = nullptr;
    uint64_t       all_comps_cnt = 0;
    std::vector<uint64_t> comp_tokens;
    std::vector<uint64_t> target_comp_tokens;
    std::mutex mask_mtx;
    std::unordered_map<const uint8_t*, std::shared_ptr<const std::vector<uint8_t>>> mask_by_src_comp;
};

std::mutex g_road_csr_mutex;
std::mutex g_road_csr_build_mutex;
std::vector<std::shared_ptr<const RoadCSR>> g_road_csr_cache;
std::shared_ptr<const TargetNodeCache> g_target_node_cache;
std::shared_ptr<CompanyCompatCache> g_company_compat_cache;

static void clear_road_csr_cache() {
    std::lock_guard<std::mutex> lock(g_road_csr_mutex);
    g_road_csr_cache.clear();
    g_target_node_cache.reset();
    g_company_compat_cache.reset();
}

static std::shared_ptr<const std::vector<uint8_t>> get_or_build_compat_mask(
    const uint8_t* src_comp,
    const PrismArray<void*>* all_comps_arr,
    const PrismArray<uint8_t>* targets_arr) {
    if (!src_comp || !all_comps_arr || !all_comps_arr->data || all_comps_arr->size == 0 ||
        !targets_arr || !targets_arr->data || targets_arr->size == 0) {
        return nullptr;
    }

    std::shared_ptr<CompanyCompatCache> cc;
    {
        std::lock_guard<std::mutex> lock(g_road_csr_mutex);
        if (!g_company_compat_cache ||
            g_company_compat_cache->targets_ptr != targets_arr->data ||
            g_company_compat_cache->targets_cnt != targets_arr->size ||
            g_company_compat_cache->all_comps_ptr != all_comps_arr->data ||
            g_company_compat_cache->all_comps_cnt != all_comps_arr->size) {
            auto ncc = std::make_shared<CompanyCompatCache>();
            ncc->targets_ptr   = targets_arr->data;
            ncc->targets_cnt   = targets_arr->size;
            ncc->all_comps_ptr = all_comps_arr->data;
            ncc->all_comps_cnt = all_comps_arr->size;
            ncc->comp_tokens.resize(static_cast<size_t>(all_comps_arr->size), 0);
            for (uint64_t ci = 0; ci < all_comps_arr->size; ++ci) {
                uint8_t* comp = static_cast<uint8_t*>(all_comps_arr->data[ci]);
                if (!comp) continue;
                uint64_t tok = 0;
                g_unit_get_token(&tok, *reinterpret_cast<const uint32_t*>(comp + 0x0c), comp);
                ncc->comp_tokens[static_cast<size_t>(ci)] = tok;
            }
            ncc->target_comp_tokens.resize(static_cast<size_t>(targets_arr->size), 0);
            for (uint64_t j = 0; j < targets_arr->size; ++j) {
                const uint8_t* dt = targets_arr->data + j * 0x30;
                const uint8_t* dest_entity = *reinterpret_cast<const uint8_t* const*>(dt + 0x00);
                if (dest_entity && dest_entity[10] == 6) {
                    ncc->target_comp_tokens[static_cast<size_t>(j)] =
                        *reinterpret_cast<const uint64_t*>(dest_entity + 0xb8);
                }
            }
            g_company_compat_cache = ncc;
        }
        cc = g_company_compat_cache;
    }

    {
        std::lock_guard<std::mutex> mlock(cc->mask_mtx);
        auto it = cc->mask_by_src_comp.find(src_comp);
        if (it != cc->mask_by_src_comp.end()) {
            return it->second;
        }
    }

    const uint64_t* out_cargos = *reinterpret_cast<const uint64_t* const*>(src_comp + 0xa0);
    const uint64_t  out_cnt    = *reinterpret_cast<const uint64_t*>(src_comp + 0xa8);
    std::shared_ptr<const std::vector<uint8_t>> result;

    if (out_cargos && out_cnt > 0) {
        std::unordered_set<uint64_t> out_set(out_cargos, out_cargos + out_cnt);
        std::unordered_set<uint64_t> allowed_dests;
        allowed_dests.reserve(static_cast<size_t>(all_comps_arr->size));
        for (uint64_t ci = 0; ci < all_comps_arr->size; ++ci) {
            const uint8_t* comp = static_cast<const uint8_t*>(all_comps_arr->data[ci]);
            if (!comp) continue;
            const uint64_t* in_cargos = *reinterpret_cast<const uint64_t* const*>(comp + 0xc8);
            const uint64_t  in_cnt    = *reinterpret_cast<const uint64_t*>(comp + 0xd0);
            for (uint64_t k = 0; k < in_cnt; ++k) {
                if (out_set.find(in_cargos[k]) != out_set.end()) {
                    allowed_dests.insert(cc->comp_tokens[static_cast<size_t>(ci)]);
                    break;
                }
            }
        }
        if (!allowed_dests.empty()) {
            auto mask = std::make_shared<std::vector<uint8_t>>(static_cast<size_t>(targets_arr->size), 1u);
            for (uint64_t j = 0; j < targets_arr->size; ++j) {
                const uint64_t dtok = cc->target_comp_tokens[static_cast<size_t>(j)];
                if (dtok != 0 && allowed_dests.find(dtok) == allowed_dests.end()) {
                    (*mask)[static_cast<size_t>(j)] = 0u;
                }
            }
            result = mask;
        }
    }

    std::lock_guard<std::mutex> mlock(cc->mask_mtx);
    auto [it, inserted] = cc->mask_by_src_comp.emplace(src_comp, result);
    return inserted ? result : it->second;
}

static std::shared_ptr<const TargetNodeCache> get_or_build_target_node_cache(
    const uint8_t* road_graph, const uint8_t* targets_ptr, uint64_t targets_cnt) {
    {
        std::lock_guard<std::mutex> lock(g_road_csr_mutex);
        if (g_target_node_cache &&
            g_target_node_cache->road_graph == road_graph &&
            g_target_node_cache->targets_ptr == targets_ptr &&
            g_target_node_cache->targets_cnt == targets_cnt) {
            return g_target_node_cache;
        }
    }

    auto tc = std::make_shared<TargetNodeCache>();
    tc->road_graph  = road_graph;
    tc->targets_ptr = targets_ptr;
    tc->targets_cnt = targets_cnt;
    tc->node_pairs.resize(static_cast<size_t>(targets_cnt), -1);
    for (uint64_t j = 0; j < targets_cnt; ++j) {
        tc->node_pairs[static_cast<size_t>(j)] =
            g_find_road_node(const_cast<uint8_t*>(road_graph), targets_ptr + j * 0x30 + 0x08);
    }

    std::lock_guard<std::mutex> lock(g_road_csr_mutex);
    g_target_node_cache = tc;
    return tc;
}

static std::shared_ptr<const RoadCSR> get_or_build_road_csr(
    const uint8_t* road_graph, uint32_t node_count,
    const uint32_t* node_adj, const uint8_t* edge_buf,
    uint32_t cost_mode, uint8_t forbid_byte,
    void* time_calc_obj, uint32_t time_calc_param4,
    const TargetNodeCache* tc) {
    const uint8_t* t_ptr = tc ? tc->targets_ptr : nullptr;
    const uint64_t t_cnt = tc ? tc->targets_cnt : 0;
    {
        std::lock_guard<std::mutex> lock(g_road_csr_mutex);
        for (const auto& entry : g_road_csr_cache) {
            if (entry->road_graph == road_graph &&
                entry->targets_ptr == t_ptr &&
                entry->targets_cnt == t_cnt &&
                entry->node_count == node_count &&
                entry->cost_mode == cost_mode &&
                entry->forbid_byte == forbid_byte &&
                entry->time_calc_obj == time_calc_obj &&
                entry->time_calc_param4 == time_calc_param4) {
                return entry;
            }
        }
    }

    std::lock_guard<std::mutex> build_lock(g_road_csr_build_mutex);
    {
        std::lock_guard<std::mutex> lock(g_road_csr_mutex);
        for (const auto& entry : g_road_csr_cache) {
            if (entry->road_graph == road_graph &&
                entry->targets_ptr == t_ptr &&
                entry->targets_cnt == t_cnt &&
                entry->node_count == node_count &&
                entry->cost_mode == cost_mode &&
                entry->forbid_byte == forbid_byte &&
                entry->time_calc_obj == time_calc_obj &&
                entry->time_calc_param4 == time_calc_param4) {
                return entry;
            }
        }
    }

    const double t0 = now_ms();
    const uint8_t forbid_mask = (forbid_byte == 3) ? 0u : static_cast<uint8_t>(1u << (forbid_byte & 31));
    auto csr = std::make_shared<RoadCSR>();
    csr->road_graph       = road_graph;
    csr->targets_ptr      = t_ptr;
    csr->targets_cnt      = t_cnt;
    csr->node_count       = node_count;
    csr->cost_mode        = cost_mode;
    csr->forbid_byte      = forbid_byte;
    csr->time_calc_obj    = time_calc_obj;
    csr->time_calc_param4 = time_calc_param4;

    const size_t cost_off  = 8u + static_cast<size_t>(cost_mode) * 4u;
    const size_t extra_off = 36u + static_cast<size_t>(cost_mode) * 4u;

    const uint8_t* node_meta_base = *reinterpret_cast<const uint8_t* const*>(road_graph + 0x10);
    const uint64_t node_meta_cnt  = *reinterpret_cast<const uint64_t*>(road_graph + 0x18);

    auto get_ferry_item = [&](uint32_t node_idx) -> const uint8_t* {
        const uint64_t pair_idx = node_idx >> 1;
        if (!node_meta_base || pair_idx >= node_meta_cnt) return nullptr;
        const uint8_t* m = node_meta_base + pair_idx * 16;
        if (*reinterpret_cast<const int32_t*>(m) != 0) return nullptr;
        const uint8_t* item = *reinterpret_cast<const uint8_t* const*>(m + 8);
        if (!item) return nullptr;
        if ((*reinterpret_cast<const uint32_t*>(item + 0x38) & 0x3f00000u) != 0x1300000u) return nullptr;
        return item;
    };

    using fn_time_calc_t = float (*)(void*, float, uint32_t, uint32_t);
    fn_time_calc_t time_calc_fn = nullptr;
    if (time_calc_obj) {
        void** vtbl = *reinterpret_cast<void***>(time_calc_obj);
        if (vtbl) time_calc_fn = reinterpret_cast<fn_time_calc_t>(vtbl[1]);
    }
    const size_t ferry_price_off = (forbid_byte == 1) ? 0x70u : ((forbid_byte == 2) ? 0x78u : 0x68u);

    std::vector<uint32_t> raw_off(static_cast<size_t>(node_count) + 1);
    uint32_t total_valid = 0;
    for (uint32_t u = 0; u < node_count; ++u) {
        raw_off[u] = total_valid;
        const uint32_t adj = node_adj[u];
        const uint32_t e_start = adj & 0x00ffffffu;
        const uint32_t e_cnt   = adj >> 24;
        const uint8_t* e = edge_buf + static_cast<size_t>(e_start) * 0x3cu;
        for (uint32_t k = 0; k < e_cnt; ++k, e += 0x3cu) {
            const float ec = *reinterpret_cast<const float*>(e + cost_off);
            if (!(ec < FLT_MAX)) continue;
            if ((e[32] & forbid_mask) != 0) continue;
            ++total_valid;
        }
    }
    raw_off[node_count] = total_valid;
    std::vector<HotEdge8> raw_hot(total_valid);
    std::vector<ColdEdge24> raw_cold(total_valid);

    uint32_t out_idx = 0;
    for (uint32_t u = 0; u < node_count; ++u) {
        const uint8_t* u_ferry_item = get_ferry_item(u);
        const uint32_t adj = node_adj[u];
        const uint32_t e_start = adj & 0x00ffffffu;
        const uint32_t e_cnt   = adj >> 24;
        const uint8_t* e = edge_buf + static_cast<size_t>(e_start) * 0x3cu;
        for (uint32_t k = 0; k < e_cnt; ++k, e += 0x3cu) {
            const float ec = *reinterpret_cast<const float*>(e + cost_off);
            if (!(ec < FLT_MAX)) continue;
            if ((e[32] & forbid_mask) != 0) continue;

            const uint32_t v = *reinterpret_cast<const uint32_t*>(e);
            float edist = *reinterpret_cast<const float*>(e + 4);
            float etime = 0.0f;
            float fdist = 0.0f;
            float ftime = 0.0f;
            int32_t fcost = 0;
            uint32_t is_ferry = 0;

            if (u_ferry_item) {
                const uint8_t* v_ferry_item = get_ferry_item(v);
                if (v_ferry_item) {
                    const uint8_t* u_ferry = *reinterpret_cast<const uint8_t* const*>(u_ferry_item + 0x28);
                    if (u_ferry) {
                        const uint8_t* const* dests = *reinterpret_cast<const uint8_t* const* const*>(u_ferry + 0x88);
                        const uint64_t dest_cnt     = *reinterpret_cast<const uint64_t*>(u_ferry + 0x90);
                        const uint8_t* fdata        = *reinterpret_cast<const uint8_t* const*>(u_ferry + 0x78);
                        const uint64_t conn_cnt     = fdata ? *reinterpret_cast<const uint64_t*>(fdata + 0x80) : 0;
                        const uint8_t* conn_arr     = fdata ? *reinterpret_cast<const uint8_t* const*>(fdata + 0x78) : nullptr;
                        for (uint64_t fi = 0; fi < dest_cnt && fi < conn_cnt; ++fi) {
                            if (dests[fi] == v_ferry_item) {
                                const uint8_t* conn = *reinterpret_cast<const uint8_t* const*>(conn_arr + 8 + fi * 0x10);
                                if (conn) {
                                    edist    = *reinterpret_cast<const float*>(conn + 0x14) * 1000.0f;
                                    etime    = static_cast<float>(*reinterpret_cast<const uint32_t*>(conn + 0x10)) * 60.0f;
                                    fdist    = edist;
                                    ftime    = etime;
                                    fcost    = static_cast<int32_t>(*reinterpret_cast<const int64_t*>(conn + ferry_price_off));
                                    is_ferry = 1;
                                }
                                break;
                            }
                        }
                    }
                }
            }

            if (!is_ferry) {
                if (time_calc_fn) {
                    const uint32_t extra = *reinterpret_cast<const uint32_t*>(e + extra_off);
                    etime = time_calc_fn(time_calc_obj, edist, extra, time_calc_param4);
                } else {
                    etime = edist * 0.058139533f;
                }
            }

            const float safe_ec = (ec < 0.0f) ? 0.0f : ec;
            bool merged_dup = false;
            for (uint32_t pi = raw_off[u]; pi < out_idx; ++pi) {
                if (raw_hot[pi].v == v) {
                    if (safe_ec < raw_hot[pi].ec) {
                        raw_hot[pi].ec = safe_ec;
                        raw_cold[pi]   = ColdEdge24{edist, etime, fdist, ftime, fcost, is_ferry};
                    }
                    merged_dup = true;
                    break;
                }
            }
            if (!merged_dup) {
                raw_hot[out_idx]  = HotEdge8{v, safe_ec};
                raw_cold[out_idx] = ColdEdge24{edist, etime, fdist, ftime, fcost, is_ferry};
                ++out_idx;
            }
        }
        raw_off[u + 1] = out_idx;
    }
    const uint32_t dedup_removed = total_valid - out_idx;
    total_valid = out_idx;
    raw_hot.resize(total_valid);
    raw_cold.resize(total_valid);

    if (tc && !tc->node_pairs.empty()) {
        std::vector<uint8_t> is_term(node_count, 0);
        std::vector<uint32_t> bfs_q;
        bfs_q.reserve(node_count / 2);
        for (int32_t np : tc->node_pairs) {
            if (np < 0) continue;
            const uint32_t n0 = static_cast<uint32_t>(np * 2);
            if (n0 < node_count && !is_term[n0]) { is_term[n0] = 1; bfs_q.push_back(n0); }
            if (n0 + 1 < node_count && !is_term[n0 + 1]) { is_term[n0 + 1] = 1; bfs_q.push_back(n0 + 1); }
        }

        std::vector<uint32_t> rev_off(static_cast<size_t>(node_count) + 1, 0);
        for (uint32_t u = 0; u < node_count; ++u) {
            for (uint32_t ei = raw_off[u]; ei < raw_off[u + 1]; ++ei) {
                const uint32_t v = raw_hot[ei].v;
                if (v < node_count) ++rev_off[v + 1];
            }
        }
        for (uint32_t u = 0; u < node_count; ++u) rev_off[u + 1] += rev_off[u];
        std::vector<uint32_t> rev_src(rev_off[node_count]);
        {
            std::vector<uint32_t> rev_cur(rev_off.begin(), rev_off.begin() + node_count);
            for (uint32_t u = 0; u < node_count; ++u) {
                for (uint32_t ei = raw_off[u]; ei < raw_off[u + 1]; ++ei) {
                    const uint32_t v = raw_hot[ei].v;
                    if (v < node_count) rev_src[rev_cur[v]++] = u;
                }
            }
        }

        std::vector<uint8_t> fwd_vis(node_count, 0);
        for (uint32_t s : bfs_q) fwd_vis[s] = 1;
        for (size_t qi = 0; qi < bfs_q.size(); ++qi) {
            const uint32_t u = bfs_q[qi];
            for (uint32_t ei = raw_off[u]; ei < raw_off[u + 1]; ++ei) {
                const uint32_t v = raw_hot[ei].v;
                if (v < node_count && !fwd_vis[v]) {
                    fwd_vis[v] = 1;
                    bfs_q.push_back(v);
                }
            }
        }

        bfs_q.clear();
        std::vector<uint8_t> rev_vis(node_count, 0);
        for (uint32_t u = 0; u < node_count; ++u) {
            if (is_term[u]) { rev_vis[u] = 1; bfs_q.push_back(u); }
        }
        for (size_t qi = 0; qi < bfs_q.size(); ++qi) {
            const uint32_t u = bfs_q[qi];
            for (uint32_t ri = rev_off[u]; ri < rev_off[u + 1]; ++ri) {
                const uint32_t p = rev_src[ri];
                if (!rev_vis[p]) {
                    rev_vis[p] = 1;
                    bfs_q.push_back(p);
                }
            }
        }

        std::vector<uint8_t> alive(node_count, 0);
        uint32_t pruned_cnt = 0;
        for (uint32_t u = 0; u < node_count; ++u) {
            if (is_term[u] || (fwd_vis[u] && rev_vis[u])) {
                alive[u] = 1;
            } else {
                ++pruned_cnt;
            }
        }

        std::vector<uint32_t> orig_to_alive(node_count, 0xFFFFFFFFu);
        uint32_t alive_n = 0;
        for (uint32_t u = 0; u < node_count; ++u) {
            if (alive[u]) orig_to_alive[u] = alive_n++;
        }

        struct PoolEdge {
            uint32_t   u;
            uint32_t   v;
            float      ec;
            ColdEdge24 cold;
            int32_t    out_prev;
            int32_t    out_next;
            int32_t    in_prev;
            int32_t    in_next;
        };

        std::vector<PoolEdge> pool;
        pool.reserve(static_cast<size_t>(total_valid) + 65536);
        std::vector<int32_t> free_ids;
        free_ids.reserve(65536);

        std::vector<int32_t>  out_head(alive_n, -1);
        std::vector<int32_t>  in_head(alive_n, -1);
        std::vector<uint16_t> out_deg(alive_n, 0);
        std::vector<uint16_t> in_deg(alive_n, 0);
        std::vector<uint8_t>  live_flag(alive_n, 1);
        std::vector<uint8_t>  pinned(alive_n, 0);

        auto link_edge = [&](uint32_t u, uint32_t v, float ec, const ColdEdge24& cold) {
            int32_t eid;
            if (!free_ids.empty()) {
                eid = free_ids.back();
                free_ids.pop_back();
            } else {
                eid = static_cast<int32_t>(pool.size());
                pool.emplace_back();
            }
            PoolEdge& e = pool[static_cast<size_t>(eid)];
            e.u        = u;
            e.v        = v;
            e.ec       = ec;
            e.cold     = cold;
            e.out_prev = -1;
            e.out_next = out_head[u];
            if (out_head[u] != -1) pool[static_cast<size_t>(out_head[u])].out_prev = eid;
            out_head[u] = eid;
            ++out_deg[u];

            e.in_prev = -1;
            e.in_next = in_head[v];
            if (in_head[v] != -1) pool[static_cast<size_t>(in_head[v])].in_prev = eid;
            in_head[v] = eid;
            ++in_deg[v];
        };

        auto unlink_edge = [&](int32_t eid) {
            const PoolEdge& e = pool[static_cast<size_t>(eid)];
            if (e.out_prev != -1) pool[static_cast<size_t>(e.out_prev)].out_next = e.out_next;
            else                  out_head[e.u] = e.out_next;
            if (e.out_next != -1) pool[static_cast<size_t>(e.out_next)].out_prev = e.out_prev;
            --out_deg[e.u];

            if (e.in_prev != -1) pool[static_cast<size_t>(e.in_prev)].in_next = e.in_next;
            else                 in_head[e.v] = e.in_next;
            if (e.in_next != -1) pool[static_cast<size_t>(e.in_next)].in_prev = e.in_prev;
            --in_deg[e.v];

            free_ids.push_back(eid);
        };

        auto find_edge = [&](uint32_t u, uint32_t v) -> int32_t {
            for (int32_t eid = out_head[u]; eid != -1; eid = pool[static_cast<size_t>(eid)].out_next) {
                if (pool[static_cast<size_t>(eid)].v == v) return eid;
            }
            return -1;
        };

        for (uint32_t u = 0; u < node_count; ++u) {
            const uint32_t au = orig_to_alive[u];
            if (au == 0xFFFFFFFFu) continue;
            if (is_term[u]) pinned[au] = 1;
            const uint32_t b = raw_off[u];
            const uint32_t e = raw_off[u + 1];
            for (uint32_t ei = b; ei < e; ++ei) {
                const uint32_t v = raw_hot[ei].v;
                if (v >= node_count) continue;
                const uint32_t av = orig_to_alive[v];
                if (av == 0xFFFFFFFFu || av == au) continue;
                link_edge(au, av, raw_hot[ei].ec, raw_cold[ei]);
                if (raw_cold[ei].is_ferry != 0) {
                    pinned[au] = 1;
                    pinned[av] = 1;
                }
            }
        }

        uint32_t max_deg_limit = 4;
        uint32_t extra_budget  = 0;
        uint32_t nbr_deg_cap   = 16;

        auto is_contractible = [&](uint32_t u) -> bool {
            if (!live_flag[u] || pinned[u]) return false;
            const uint32_t od = out_deg[u];
            const uint32_t id = in_deg[u];
            if (od <= 1 || id <= 1) return true;
            if (od <= max_deg_limit && id <= max_deg_limit) {
                for (int32_t eid = in_head[u]; eid != -1; eid = pool[static_cast<size_t>(eid)].in_next) {
                    if (out_deg[pool[static_cast<size_t>(eid)].u] > nbr_deg_cap) return false;
                }
                for (int32_t eid = out_head[u]; eid != -1; eid = pool[static_cast<size_t>(eid)].out_next) {
                    if (in_deg[pool[static_cast<size_t>(eid)].v] > nbr_deg_cap) return false;
                }
                uint32_t added = 0;
                const uint32_t budget = id + od + extra_budget;
                for (int32_t ieid = in_head[u]; ieid != -1; ieid = pool[static_cast<size_t>(ieid)].in_next) {
                    const uint32_t p = pool[static_cast<size_t>(ieid)].u;
                    for (int32_t oeid = out_head[u]; oeid != -1; oeid = pool[static_cast<size_t>(oeid)].out_next) {
                        const uint32_t v = pool[static_cast<size_t>(oeid)].v;
                        if (p == v) continue;
                        if (find_edge(p, v) == -1) {
                            if (++added > budget) return false;
                        }
                    }
                }
                return true;
            }
            return false;
        };

        struct SnapEdge {
            uint32_t   peer;
            float      ec;
            ColdEdge24 cold;
        };
        std::vector<SnapEdge> inc;
        std::vector<SnapEdge> outc;
        inc.reserve(16);
        outc.reserve(16);

        std::vector<uint8_t> in_q(alive_n, 0);
        std::vector<uint32_t> cq;
        cq.reserve(alive_n);

        uint32_t contracted_cnt = 0;
        auto run_contraction_pass = [&]() {
            cq.clear();
            for (uint32_t u = 0; u < alive_n; ++u) {
                if (live_flag[u] && !pinned[u] && (out_deg[u] <= 1 || in_deg[u] <= 1)) {
                    in_q[u] = 1;
                    cq.push_back(u);
                }
            }
            for (uint32_t u = 0; u < alive_n; ++u) {
                if (!in_q[u] && is_contractible(u)) {
                    in_q[u] = 1;
                    cq.push_back(u);
                }
            }

            for (size_t qi = 0; qi < cq.size(); ++qi) {
                const uint32_t u = cq[qi];
                in_q[u] = 0;
                if (!is_contractible(u)) continue;

                inc.clear();
                while (in_head[u] != -1) {
                    const int32_t eid = in_head[u];
                    const PoolEdge& e = pool[static_cast<size_t>(eid)];
                    inc.push_back(SnapEdge{e.u, e.ec, e.cold});
                    unlink_edge(eid);
                }
                outc.clear();
                while (out_head[u] != -1) {
                    const int32_t eid = out_head[u];
                    const PoolEdge& e = pool[static_cast<size_t>(eid)];
                    outc.push_back(SnapEdge{e.v, e.ec, e.cold});
                    unlink_edge(eid);
                }

                for (const auto& ie : inc) {
                    for (const auto& oe : outc) {
                        if (ie.peer == oe.peer) continue;
                        float nec = ie.ec + oe.ec;
                        if (nec > FLT_MAX) nec = FLT_MAX;
                        ColdEdge24 nc = ie.cold;
                        nc.dist += oe.cold.dist;
                        nc.time += oe.cold.time;
                        const int32_t ex = find_edge(ie.peer, oe.peer);
                        if (ex != -1) {
                            PoolEdge& pe = pool[static_cast<size_t>(ex)];
                            if (nec < pe.ec) {
                                pe.ec   = nec;
                                pe.cold = nc;
                            }
                        } else {
                            link_edge(ie.peer, oe.peer, nec, nc);
                        }
                    }
                }

                live_flag[u] = 0;
                ++contracted_cnt;

                for (const auto& ie : inc) {
                    if (!in_q[ie.peer] && is_contractible(ie.peer)) { in_q[ie.peer] = 1; cq.push_back(ie.peer); }
                }
                for (const auto& oe : outc) {
                    if (!in_q[oe.peer] && is_contractible(oe.peer)) { in_q[oe.peer] = 1; cq.push_back(oe.peer); }
                }
            }
        };

        max_deg_limit = 4; extra_budget = 0; nbr_deg_cap = 16;
        run_contraction_pass();

        max_deg_limit = 6; extra_budget = 2; nbr_deg_cap = 24;
        run_contraction_pass();

        std::vector<uint32_t> alive_to_compact(alive_n, 0xFFFFFFFFu);
        uint32_t compact_n = 0;
        size_t total_out_edges = 0;
        for (uint32_t au = 0; au < alive_n; ++au) {
            if (live_flag[au]) {
                alive_to_compact[au] = compact_n++;
                total_out_edges += out_deg[au];
            }
        }

        csr->orig_to_compact.assign(node_count, 0xFFFFFFFFu);
        for (uint32_t u = 0; u < node_count; ++u) {
            const uint32_t au = orig_to_alive[u];
            if (au != 0xFFFFFFFFu && live_flag[au]) {
                csr->orig_to_compact[u] = alive_to_compact[au];
            }
        }
        csr->compact_count = compact_n;
        csr->row_off.resize(static_cast<size_t>(compact_n) + 1);
        csr->hot_edges.reserve(total_out_edges);
        csr->cold_edges.reserve(total_out_edges);

        uint32_t d1 = 0, d2 = 0, d3 = 0;
        for (uint32_t au = 0; au < alive_n; ++au) {
            const uint32_t cu = alive_to_compact[au];
            if (cu == 0xFFFFFFFFu) continue;
            csr->row_off[cu] = static_cast<uint32_t>(csr->hot_edges.size());
            const uint16_t od = out_deg[au];
            if (od == 1) ++d1;
            else if (od == 2) ++d2;
            else if (od >= 3) ++d3;
            for (int32_t eid = out_head[au]; eid != -1; eid = pool[static_cast<size_t>(eid)].out_next) {
                const PoolEdge& oe = pool[static_cast<size_t>(eid)];
                const uint32_t cv = alive_to_compact[oe.v];
                if (cv != 0xFFFFFFFFu) {
                    csr->hot_edges.push_back(HotEdge8{cv, oe.ec});
                    csr->cold_edges.push_back(oe.cold);
                }
            }
        }
        csr->row_off[compact_n] = static_cast<uint32_t>(csr->hot_edges.size());
        log_msg(SCS_LOG_TYPE_message,
                "RoadCSR core+contracted: %u -> %u nodes (%.2fx; pruned=%u, contracted=%u, dedup=%u; deg1=%u,deg2=%u,deg3+=%u), %u -> %zu edges in %.1f ms",
                node_count, compact_n,
                compact_n ? (static_cast<double>(node_count) / static_cast<double>(compact_n)) : 1.0,
                pruned_cnt, contracted_cnt, dedup_removed, d1, d2, d3,
                total_valid, csr->hot_edges.size(), now_ms() - t0);
    } else {
        csr->compact_count = node_count;
        csr->orig_to_compact.resize(node_count);
        for (uint32_t u = 0; u < node_count; ++u) csr->orig_to_compact[u] = u;
        csr->row_off    = std::move(raw_off);
        csr->hot_edges  = std::move(raw_hot);
        csr->cold_edges = std::move(raw_cold);
    }

    std::lock_guard<std::mutex> lock(g_road_csr_mutex);
    for (const auto& entry : g_road_csr_cache) {
        if (entry->road_graph == road_graph &&
            entry->targets_ptr == t_ptr &&
            entry->targets_cnt == t_cnt &&
            entry->node_count == node_count &&
            entry->cost_mode == cost_mode &&
            entry->forbid_byte == forbid_byte &&
            entry->time_calc_obj == time_calc_obj &&
            entry->time_calc_param4 == time_calc_param4) {
            return entry;
        }
    }
    g_road_csr_cache.push_back(csr);
    return csr;
}

struct NavResultEdge16 {
    void*    dest_entity;
    uint16_t dist_km;
    uint16_t time_min;
    uint16_t cost_idx;
    uint16_t pad;
};
static_assert(sizeof(NavResultEdge16) == 16, "NavResultEdge16 must be 16 bytes");

void detour_dijkstra_run(void* task_ptr) {
    if (!task_ptr || !g_exe_base) {
        g_hook_dijkstra_run.orig<fn_dijkstra_run_t>()(task_ptr);
        return;
    }

    void* task_vtbl = *reinterpret_cast<void**>(task_ptr);
    if (task_vtbl != reinterpret_cast<void*>(g_exe_base + RVA_NAVGENTASK_VT)) {
        g_hook_dijkstra_run.orig<fn_dijkstra_run_t>()(task_ptr);
        return;
    }

    const double td0 = now_ms();

    auto* tb = static_cast<uint8_t*>(task_ptr);
    auto* t  = static_cast<uint64_t*>(task_ptr);
    if (tb[0x24] != 0) return;
    const int32_t start_pair = *reinterpret_cast<const int32_t*>(tb + 0x48);
    if (start_pair == -1) return;

    auto* road_graph = reinterpret_cast<const uint8_t*>(t[7]);
    if (!road_graph) return;
    const uint32_t node_count = *reinterpret_cast<const uint32_t*>(road_graph + 0x68);
    if (node_count == 0) return;

    const auto* node_adj = *reinterpret_cast<const uint32_t* const*>(road_graph + 0x60);
    const auto* edge_buf = *reinterpret_cast<const uint8_t* const*>(road_graph + 0x88);
    if (!node_adj || !edge_buf) return;

    const uint32_t cost_mode       = *reinterpret_cast<const uint32_t*>(tb + 0x40);
    const uint8_t  forbid_byte     = tb[0x44];
    void*          time_calc_obj   = *reinterpret_cast<void**>(tb + 0x78);
    const uint32_t time_calc_param = *reinterpret_cast<const uint32_t*>(tb + 0x80);
    uint32_t start_dir = *reinterpret_cast<const uint32_t*>(tb + 0x4c);
    uint32_t dir_lo = start_dir, dir_hi = start_dir;
    if (start_dir == 2) {
        dir_lo = 0;
        dir_hi = 1;
    }

    auto* targets_arr_pre = *reinterpret_cast<const PrismArray<uint8_t>* const*>(tb + 0x90);
    std::shared_ptr<const TargetNodeCache> tc_pre;
    if (g_find_road_node && targets_arr_pre && targets_arr_pre->data && targets_arr_pre->size > 0) {
        tc_pre = get_or_build_target_node_cache(road_graph, targets_arr_pre->data, targets_arr_pre->size);
    }

    auto csr = get_or_build_road_csr(road_graph, node_count, node_adj, edge_buf,
                                     cost_mode, forbid_byte, time_calc_obj, time_calc_param,
                                     tc_pre.get());
    const uint32_t    compact_count   = csr->compact_count;
    const uint32_t*   orig_to_compact = csr->orig_to_compact.data();
    const uint32_t*   csr_off         = csr->row_off.data();
    const HotEdge8*   hot_edges       = csr->hot_edges.data();
    const ColdEdge24* cold_edges      = csr->cold_edges.data();

    thread_local DijkstraWorkspace ws;
    ws.ensure(compact_count);
    ws.rheap.clear();
    ws.touched.clear();
    ws.settled.clear();

    uint32_t*    dist_key   = ws.dist_key.data();
    ParentInfo8* parent_arr = ws.parent.data();
    NodeAcc32*   acc_arr    = ws.acc.data();

    for (uint32_t d = dir_lo; d <= dir_hi; ++d) {
        const uint32_t s_orig = static_cast<uint32_t>(start_pair * 2) + d;
        if (s_orig >= node_count) continue;
        const uint32_t s_idx = orig_to_compact[s_orig];
        if (s_idx >= compact_count) continue;
        ws.touched.push_back(s_idx);
        dist_key[s_idx]   = 0u;
        parent_arr[s_idx] = ParentInfo8{0xFFFFFFFFu, 0u};
        ws.rheap.push(0u, s_idx);
    }

    uint32_t pops = 0;
    bool cancelled = false;
    while (!ws.rheap.empty()) {
        if ((++pops & 511u) == 0 && tb[0x24] != 0) {
            cancelled = true;
            break;
        }
        const RadixItem cur = ws.rheap.pop();
        const uint32_t u = cur.u;
        const uint32_t dk = dist_key[u];
        if (cur.key != dk) continue;
        dist_key[u] = dk | 0x80000000u;
        ws.settled.push_back(u);

        const float d_u = key_to_float(cur.key);
        const uint32_t e_begin = csr_off[u];
        const uint32_t e_end   = csr_off[u + 1];

        for (uint32_t ei = e_begin; ei < e_end; ++ei) {
            const HotEdge8& he = hot_edges[ei];
            const uint32_t v = he.v;
            const uint32_t v_dk = dist_key[v];
            if (v_dk & 0x80000000u) continue;

            float cand = he.ec + d_u;
            if (cand > FLT_MAX) cand = FLT_MAX;
            const uint32_t cand_k = float_to_key(cand);
            if (cand_k < v_dk) {
                if (v_dk == kFltMaxKey) {
                    ws.touched.push_back(v);
                }
                dist_key[v]   = cand_k;
                parent_arr[v] = ParentInfo8{u, ei};
                ws.rheap.push(cand_k, v);
            }
        }
    }

    if (!cancelled) {
        for (uint32_t u : ws.settled) {
            const ParentInfo8 p = parent_arr[u];
            if (p.u == 0xFFFFFFFFu) {
                acc_arr[u] = NodeAcc32{0.0f, 0.0f, 0.0f, 0.0f, 0, 0};
            } else {
                const NodeAcc32& au = acc_arr[p.u];
                const ColdEdge24& ce = cold_edges[p.edge_idx];
                acc_arr[u] = NodeAcc32{
                    au.total_dist  + ce.dist,
                    au.total_time  + ce.time,
                    au.ferry_dist  + ce.ferry_dist,
                    au.ferry_time  + ce.ferry_time,
                    au.ferry_cost  + ce.ferry_cost,
                    au.ferry_count + ce.is_ferry
                };
            }
        }
    }

    if (!cancelled && g_find_road_node && g_unit_get_token && g_navcost_append) {
        const uint64_t my_idx = *reinterpret_cast<const uint64_t*>(tb + 0x88);
        auto* targets_arr = *reinterpret_cast<const PrismArray<uint8_t>* const*>(tb + 0x90);
        if (targets_arr && my_idx < targets_arr->size && targets_arr->data) {
            const uint8_t* targets_base = targets_arr->data;
            const uint64_t num_targets  = targets_arr->size;
            const uint8_t* src_t = targets_base + my_idx * 0x30;

            void* src_nav = *reinterpret_cast<void* const*>(src_t + 0x20);
            if (src_nav && *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(src_nav) + 8) < 0) {
                *reinterpret_cast<void**>(tb + 0xa0) = src_nav;
            } else {
                *reinterpret_cast<void**>(tb + 0xa0) = nullptr;
            }

            std::shared_ptr<const std::vector<uint8_t>> compat_mask_ptr;
            const uint8_t* compat_mask = nullptr;
            const uint8_t* src_entity = *reinterpret_cast<const uint8_t* const*>(src_t + 0x00);
            auto* all_comps_arr = *reinterpret_cast<const PrismArray<void*>* const*>(tb + 0x98);
            if (src_entity && src_entity[10] == 6 && all_comps_arr && all_comps_arr->data && all_comps_arr->size > 0) {
                const uint8_t* src_comp = *reinterpret_cast<const uint8_t* const*>(src_t + 0x28);
                if (src_comp) {
                    compat_mask_ptr = get_or_build_compat_mask(src_comp, all_comps_arr, targets_arr);
                    if (compat_mask_ptr) compat_mask = compat_mask_ptr->data();
                }
            }

            auto tc = tc_pre ? tc_pre : get_or_build_target_node_cache(road_graph, targets_base, num_targets);
            const int32_t* t_nodes = tc->node_pairs.data();

            const int32_t  src_f0  = *reinterpret_cast<const int32_t*>(src_t + 0x08);
            const uint32_t src_f1  = *reinterpret_cast<const uint32_t*>(src_t + 0x0c);
            const uint64_t src_f2  = *reinterpret_cast<const uint64_t*>(src_t + 0x10);
            const uint32_t src_dir = *reinterpret_cast<const uint32_t*>(src_t + 0x18);

            auto* out_arr  = reinterpret_cast<PrismArray<NavResultEdge16>*>(tb + 0xa8);
            auto* cost_arr = reinterpret_cast<PrismArray<NavCost>*>(tb + 0xd0);

            auto& local_out = ws.local_out;
            local_out.clear();
            if (local_out.capacity() < num_targets) local_out.reserve(static_cast<size_t>(num_targets));
            auto& local_cost_map = ws.local_cost_map;
            local_cost_map.clear();

            for (uint64_t j = 0; j < num_targets; ++j) {
                if (j == my_idx) continue;
                if (compat_mask && !compat_mask[static_cast<size_t>(j)]) continue;
                const uint8_t* dt = targets_base + j * 0x30;

                const int32_t  df0  = *reinterpret_cast<const int32_t*>(dt + 0x08);
                const uint32_t df1  = *reinterpret_cast<const uint32_t*>(dt + 0x0c);
                const uint64_t df2  = *reinterpret_cast<const uint64_t*>(dt + 0x10);
                const uint32_t ddir = *reinterpret_cast<const uint32_t*>(dt + 0x18);
                if (df0 == src_f0 && df1 == src_f1 && df2 == src_f2 &&
                    (src_dir == 2 || ddir == 2 || src_dir == ddir)) {
                    continue;
                }

                uint8_t* dest_entity = *reinterpret_cast<uint8_t* const*>(dt + 0x00);

                const int32_t node_pair = t_nodes[static_cast<size_t>(j)];
                if (node_pair < 0) continue;

                uint32_t best_v = 0xFFFFFFFFu;
                uint32_t best_k = kFltMaxKey;
                for (uint32_t d = 0; d < 2; ++d) {
                    if (ddir != 2 && ddir != d) continue;
                    const uint32_t v_orig = static_cast<uint32_t>(node_pair * 2) + d;
                    if (v_orig >= node_count) continue;
                    const uint32_t v = orig_to_compact[v_orig];
                    if (v >= compact_count) continue;
                    const uint32_t v_dk = dist_key[v];
                    if ((v_dk & 0x80000000u) == 0) continue;
                    const uint32_t k = v_dk & 0x7fffffffu;
                    if (best_v == 0xFFFFFFFFu || k < best_k) {
                        best_k = k;
                        best_v = v;
                    }
                }
                if (best_v == 0xFFFFFFFFu) continue;

                const NodeAcc32& a = acc_arr[best_v];
                const float road_km = (a.total_dist - a.ferry_dist) * 0.001f;
                if (road_km <= 0.0f) continue;

                uint16_t cost_idx = 0xffffu;
                if (a.ferry_count > 0) {
                    NavCost nc{};
                    nc.a = static_cast<uint16_t>(static_cast<int16_t>(static_cast<int>(a.ferry_time * 0.016666668f)));
                    nc.b = static_cast<uint16_t>(static_cast<int16_t>(a.ferry_cost));
                    nc.c = static_cast<uint16_t>(static_cast<int16_t>(static_cast<int>(a.ferry_dist * 0.001f)));
                    const uint64_t key = (static_cast<uint64_t>(nc.a)) |
                                         (static_cast<uint64_t>(nc.b) << 16) |
                                         (static_cast<uint64_t>(nc.c) << 32);
                    uint16_t existing_idx = 0;
                    if (local_cost_map.find(key, existing_idx)) {
                        cost_idx = existing_idx;
                    } else {
                        cost_idx = static_cast<uint16_t>(cost_arr->size);
                        g_navcost_append(cost_arr, &nc);
                        local_cost_map.insert(key, cost_idx);
                    }
                }

                uint16_t dist_km = static_cast<uint16_t>(static_cast<int>(road_km));
                if (dist_km < 1) dist_km = 1;
                uint16_t time_min = static_cast<uint16_t>(static_cast<int>(a.total_time * 0.016666668f));
                if (time_min < 1) time_min = 1;

                local_out.push_back(NavResultEdge16{dest_entity, dist_km, time_min, cost_idx, 0});
            }

            if (!local_out.empty()) {
                const size_t n_out = local_out.size();
                if (n_out > 1) {
                    auto& tmp = ws.sort_tmp;
                    if (tmp.size() < n_out) tmp.resize(n_out);
                    uint32_t cnt0[256]{};
                    uint32_t cnt1[256]{};
                    for (size_t i = 0; i < n_out; ++i) {
                        const uint16_t d = local_out[i].dist_km;
                        ++cnt0[d & 0xffu];
                        ++cnt1[d >> 8];
                    }
                    uint32_t sum0 = 0, sum1 = 0;
                    for (int b = 0; b < 256; ++b) {
                        const uint32_t c0 = cnt0[b]; cnt0[b] = sum0; sum0 += c0;
                        const uint32_t c1 = cnt1[b]; cnt1[b] = sum1; sum1 += c1;
                    }
                    for (size_t i = 0; i < n_out; ++i) {
                        tmp[cnt0[local_out[i].dist_km & 0xffu]++] = local_out[i];
                    }
                    for (size_t i = 0; i < n_out; ++i) {
                        local_out[cnt1[tmp[i].dist_km >> 8]++] = tmp[i];
                    }
                }
                if (out_arr->capacity < n_out && out_arr->vtable && out_arr->vtable->reserve) {
                    out_arr->vtable->reserve(out_arr, n_out);
                }
                if (out_arr->data && out_arr->capacity >= n_out) {
                    std::memcpy(out_arr->data, local_out.data(), n_out * sizeof(NavResultEdge16));
                    out_arr->size = n_out;
                }
            }
        }
    }

    for (uint32_t u : ws.touched) {
        dist_key[u] = kFltMaxKey;
    }
    ws.touched.clear();
    ws.settled.clear();
    ws.rheap.clear();
    g_navgen_dijkstra_us.fetch_add(static_cast<uint64_t>((now_ms() - td0) * 1000.0), std::memory_order_relaxed);
    g_navgen_task_count.fetch_add(1, std::memory_order_relaxed);
}

struct RgNodePair16 {
    int32_t kind;
    int32_t idx;
    void*   ptr;
};
static_assert(sizeof(RgNodePair16) == 16, "RgNodePair16 must be 16 bytes");

struct RgIntVec3 {
    int32_t x, y, z;
};
static_assert(sizeof(RgIntVec3) == 12, "RgIntVec3 must be 12 bytes");

struct RgEdge60 {
    int32_t target_node;
    float   length;
    float   costs[6];
    uint8_t flags;
    uint8_t pad[3];
    int32_t extra[6];
};
static_assert(sizeof(RgEdge60) == 60, "RgEdge60 must be 60 bytes");

struct LocalU32PrismArray {
    PrismArrayVtable*      vtable;
    uint32_t*              data;
    uint64_t               size;
    uint64_t               capacity;
    std::vector<uint32_t>* backing;

    static uint8_t reserve_cb(void* self_ptr, uint64_t new_cap) {
        auto* self = static_cast<LocalU32PrismArray*>(self_ptr);
        if (new_cap > self->backing->size()) {
            self->backing->resize(static_cast<size_t>(std::max<uint64_t>(new_cap, self->backing->size() * 2)));
        }
        self->data     = self->backing->data();
        self->capacity = self->backing->size();
        return 1;
    }
};

static PrismArrayVtable g_local_u32_vtbl = { nullptr, nullptr, nullptr, &LocalU32PrismArray::reserve_cb };

void detour_road_graph_build(void* rg_raw, uint32_t p2, void* items_raw, uint64_t p4_raw, void* filter_raw) {
    auto* items_arr = static_cast<PrismArray<void*>*>(items_raw);
    if (!rg_raw || !items_arr || !items_arr->data || items_arr->size < 10000 || !g_exe_base) {
        g_hook_road_build.orig<fn_road_graph_build_t>()(rg_raw, p2, items_raw, p4_raw, filter_raw);
        return;
    }

    const double t0 = now_ms();
    auto* rg_bytes = static_cast<uint8_t*>(rg_raw);
    auto* rg_u32   = reinterpret_cast<uint32_t*>(rg_raw);
    *rg_u32 = 6;
    const uint32_t num_modes = *rg_u32;

    std::vector<void*> filtered;
    filtered.reserve(static_cast<size_t>(items_arr->size / 2));
    using fn_filter_t = uint8_t (*)(void* filter, void* item);
    fn_filter_t filter_fn = filter_raw ? reinterpret_cast<fn_filter_t>((*reinterpret_cast<void***>(filter_raw))[1]) : nullptr;

    for (uint64_t i = 0; i < items_arr->size; ++i) {
        void* item = items_arr->data[i];
        if (!item) continue;
        const auto* ib = static_cast<const uint8_t*>(item);
        const uint8_t itype = ib[10];
        if (itype == 3) {
            if ((*reinterpret_cast<const uint32_t*>(ib + 0x34) & 0x2010000u) != 0) continue;
        } else if (itype == 4) {
            if ((*reinterpret_cast<const uint32_t*>(ib + 0x34) & 0x20020u) != 0) continue;
        } else if (itype != 0x13) {
            continue;
        }
        if (filter_fn && !filter_fn(filter_raw, item)) continue;
        filtered.push_back(item);
    }

    PrismArray<void*> filtered_prism{ nullptr, filtered.data(), filtered.size(), filtered.capacity() };
    using fn_build_pairs_t = void (*)(void* node_pairs_arr, void* filtered_arr);
    reinterpret_cast<fn_build_pairs_t>(g_exe_base + RVA_RG_BUILD_PAIRS)(rg_bytes + 0x08, &filtered_prism);
    const double t1 = now_ms();

    auto* pairs_arr  = reinterpret_cast<PrismArray<RgNodePair16>*>(rg_bytes + 0x08);
    auto* pos_arr    = reinterpret_cast<PrismArray<RgIntVec3>*>(rg_bytes + 0x30);
    auto* ranges_arr = reinterpret_cast<PrismArray<uint32_t>*>(rg_bytes + 0x58);
    auto* edges_arr  = reinterpret_cast<PrismArray<RgEdge60>*>(rg_bytes + 0x80);

    const uint64_t num_pairs = pairs_arr->size;
    if (num_pairs == 0 || num_pairs > 0x1fffffffULL) return;

    pos_arr->size = 0;
    if (!pos_arr->vtable->reserve(pos_arr, num_pairs)) return;
    pos_arr->size = num_pairs;

    const double d_sector   = *reinterpret_cast<const double*>(g_exe_base + RVA_RG_DBL_SECTOR);
    const double d_scale256 = *reinterpret_cast<const double*>(g_exe_base + RVA_RG_DBL_SCALE256);
    const double d_half     = *reinterpret_cast<const double*>(g_exe_base + RVA_RG_DBL_HALF);
    const double d_neg_half = *reinterpret_cast<const double*>(g_exe_base + RVA_RG_DBL_NEG_HALF);

    const unsigned hw = std::thread::hardware_concurrency();
    const size_t n_threads = std::min<size_t>(std::max<size_t>(hw ? hw : 4, 2), 8);

    {
        auto pos_worker = [&](size_t tid) {
            const uint64_t lo = (num_pairs * tid) / n_threads;
            const uint64_t hi = (num_pairs * (tid + 1)) / n_threads;
            const RgNodePair16* pairs = pairs_arr->data;
            RgIntVec3* out_pos = pos_arr->data;
            struct WorldPos16 { float x, y, z; int16_t sx, sz; };
            using fn_get_pos_t = void (*)(void* item, WorldPos16* out_p, int32_t idx);

            for (uint64_t i = lo; i < hi; ++i) {
                const RgNodePair16& np = pairs[i];
                if (np.kind == 0) {
                    const auto* p = static_cast<const int32_t*>(np.ptr);
                    out_pos[i] = RgIntVec3{p[0], p[1], p[2]};
                } else {
                    WorldPos16 wp{};
                    auto** vt = *reinterpret_cast<void***>(np.ptr);
                    reinterpret_cast<fn_get_pos_t>(vt[0x100 / 8])(np.ptr, &wp, np.idx);
                    const double dx = static_cast<double>(wp.sx) * d_sector + static_cast<double>(wp.x);
                    const double dy = static_cast<double>(wp.y);
                    const double dz = static_cast<double>(wp.sz) * d_sector + static_cast<double>(wp.z);
                    auto rbias = [&](double v) noexcept -> double {
                        return (v == 0.0) ? 0.0 : (v >= 0.0 ? d_half : d_neg_half);
                    };
                    out_pos[i] = RgIntVec3{
                        static_cast<int32_t>(dx * d_scale256 + rbias(dx)),
                        static_cast<int32_t>(dy * d_scale256 + rbias(dy)),
                        static_cast<int32_t>(dz * d_scale256 + rbias(dz))
                    };
                }
            }
        };
        std::vector<std::thread> ts;
        ts.reserve(n_threads - 1);
        for (size_t t = 1; t < n_threads; ++t) ts.emplace_back(pos_worker, t);
        pos_worker(0);
        for (auto& th : ts) th.join();
    }
    const double t2 = now_ms();

    const uint64_t want_ranges = num_pairs * 2;
    if (ranges_arr->size != want_ranges) {
        if (want_ranges < ranges_arr->size) {
            ranges_arr->size = want_ranges;
        } else {
            using fn_resize_r_t = void (*)(void* arr, uint64_t delta);
            reinterpret_cast<fn_resize_r_t>(g_exe_base + RVA_RG_RESIZE_RANGES)(ranges_arr, want_ranges - ranges_arr->size);
        }
    }

    using fn_get_nbrs_t = void (*)(void* out_u32_arr, void* rg, uint32_t u, void* item);
    using fn_calc_geom_t = uint8_t (*)(float* out_len, float* out_time, float* p3_null,
                                       uint8_t* out_flags, uint32_t* out_sdir, uint32_t* out_ddir,
                                       void** out_item, uint32_t* out_tag,
                                       void* rg, uint32_t u, uint32_t nbr);
    using fn_calc_cost_t = uint8_t (*)(void* rg, float* out_costs, int32_t* out_extra,
                                       uint32_t nmodes, uint32_t u, uint32_t nbr,
                                       void* item, uint32_t tag, float base_time, uint64_t p4);

    const auto fn_get_nbrs  = reinterpret_cast<fn_get_nbrs_t>(g_exe_base + RVA_RG_GET_NEIGHBORS);
    const auto fn_calc_geom = reinterpret_cast<fn_calc_geom_t>(g_exe_base + RVA_RG_CALC_GEOM);
    const auto fn_calc_cost = reinterpret_cast<fn_calc_cost_t>(g_exe_base + RVA_RG_CALC_COST);

    const float f_inv256  = *reinterpret_cast<const float*>(g_exe_base + RVA_RG_FLT_INV256);
    const float f_max     = *reinterpret_cast<const float*>(g_exe_base + RVA_RG_FLT_MAX);
    const float f_mul1    = *reinterpret_cast<const float*>(g_exe_base + RVA_RG_FLT_MUL1);
    const float f_mul2    = *reinterpret_cast<const float*>(g_exe_base + RVA_RG_FLT_MUL2);
    const float f_alt_mul = *reinterpret_cast<const float*>(g_exe_base + RVA_RG_FLT_ALT_MUL);
    const uint8_t alt_flg = *reinterpret_cast<const uint8_t*>(g_exe_base + RVA_RG_FLAG_ALT);

    struct ThreadChunk {
        std::vector<RgEdge60> edges;
        std::vector<uint8_t>  counts;
    };
    std::vector<ThreadChunk> chunks(n_threads);

    {
        auto edge_worker = [&](size_t tid) {
            const uint64_t lo = (num_pairs * tid) / n_threads;
            const uint64_t hi = (num_pairs * (tid + 1)) / n_threads;
            auto& ch = chunks[tid];
            ch.edges.reserve(static_cast<size_t>((hi - lo) * 3 + 64));
            ch.counts.resize(static_cast<size_t>((hi - lo) * 2), 0);

            std::vector<uint32_t> nbr_backing(64);
            LocalU32PrismArray nbrs{};
            nbrs.vtable   = &g_local_u32_vtbl;
            nbrs.data     = nbr_backing.data();
            nbrs.size     = 0;
            nbrs.capacity = nbr_backing.size();
            nbrs.backing  = &nbr_backing;

            std::vector<RgEdge60> dir_edges[2];
            dir_edges[0].reserve(16);
            dir_edges[1].reserve(16);

            const RgNodePair16* pairs = pairs_arr->data;
            const RgIntVec3* pos = pos_arr->data;

            using fn_v70_t  = uint8_t* (*)(void*, uint32_t);
            using fn_vf8_t  = int32_t (*)(void*, void*);
            using fn_v108_t = uint32_t (*)(void*, int32_t);
            using fn_v110_t = int32_t (*)(void*, int32_t, uint32_t);
            using fn_v118_t = float (*)(void*, int32_t, uint32_t);
            using fn_v120_t = float (*)(void*, int32_t, uint32_t);
            using fn_v128_t = uint32_t (*)(void*, int32_t, uint32_t);

            for (uint64_t u64 = lo; u64 < hi; ++u64) {
                const uint32_t u = static_cast<uint32_t>(u64);
                nbrs.size = 0;
                dir_edges[0].clear();
                dir_edges[1].clear();

                const RgNodePair16& np = pairs[u];
                if (np.kind == 0) {
                    const auto* node = static_cast<const uint8_t*>(np.ptr);
                    fn_get_nbrs(&nbrs, rg_raw, u, *reinterpret_cast<void* const*>(node + 0x28));
                    fn_get_nbrs(&nbrs, rg_raw, u, *reinterpret_cast<void* const*>(node + 0x20));
                } else if (np.kind == 1) {
                    fn_get_nbrs(&nbrs, rg_raw, u, np.ptr);
                }

                for (uint64_t k = 0; k < nbrs.size; ++k) {
                    const uint32_t nbr = nbrs.data[k];
                    if (nbr == u) continue;

                    float edge_len = 0.0f;
                    float edge_time = 0.0f;
                    uint8_t flags = 0;
                    uint32_t sdir = 0, ddir = 0, tag = 0;
                    void* eitem = nullptr;

                    if (!fn_calc_geom(&edge_len, &edge_time, nullptr, &flags, &sdir, &ddir,
                                      &eitem, &tag, rg_raw, u, nbr)) {
                        continue;
                    }

                    const float dx = static_cast<float>(pos[nbr].x) * f_inv256 - static_cast<float>(pos[u].x) * f_inv256;
                    const float dy = static_cast<float>(pos[nbr].y) * f_inv256 - static_cast<float>(pos[u].y) * f_inv256;
                    const float dz = static_cast<float>(pos[nbr].z) * f_inv256 - static_cast<float>(pos[u].z) * f_inv256;
                    const float euclid = std::sqrt(dx * dx + dy * dy + dz * dz);
                    if (euclid > edge_time) edge_time = euclid;

                    float costs[6]{};
                    int32_t extra[6]{};
                    if (fn_calc_cost(rg_raw, costs, extra, num_modes, u, nbr, eitem, tag, edge_time, p4_raw)) {
                        RgEdge60 e{};
                        e.target_node = static_cast<int32_t>(ddir + nbr * 2);
                        e.length      = edge_len;
                        e.flags       = flags;
                        for (uint32_t m = 0; m < num_modes; ++m) {
                            e.costs[m] = costs[m];
                            e.extra[m] = extra[m];
                        }
                        for (uint32_t m = num_modes; m < 6; ++m) {
                            *reinterpret_cast<uint32_t*>(&e.costs[m]) = 0x7f7fffffu;
                            e.extra[m] = -1;
                        }
                        if (sdir < 2) dir_edges[sdir].push_back(e);
                    }
                }

                for (uint32_t dir = 0; dir < 2; ++dir) {
                    uint8_t bflag = 0;
                    void* rev_item = nullptr;
                    uint32_t rev_tag = 0;
                    float rev_len = 0.0f;
                    float rev_time = f_max;

                    const uint8_t* node_ptr = (np.kind == 0) ? static_cast<const uint8_t*>(np.ptr) : nullptr;
                    bool fast_ferry = false;
                    if (node_ptr && ((*reinterpret_cast<const uint32_t*>(node_ptr + 0x38) & 0x3f00000u) == 0x1300000u)) {
                        fast_ferry = true;
                        rev_item = nullptr;
                        rev_len = 0.0f;
                        rev_tag = 0;
                        rev_time = 0.0f;
                    } else {
                        if (node_ptr) {
                            rev_item = (dir == 0)
                                ? *reinterpret_cast<void* const*>(node_ptr + 0x28)
                                : *reinterpret_cast<void* const*>(node_ptr + 0x20);
                        } else if (dir == 0) {
                            rev_item = np.ptr;
                        }

                        bool found_uturn = false;
                        if (rev_item) {
                            auto** vt = *reinterpret_cast<void***>(rev_item);
                            int32_t nidx = -1;
                            if (np.kind == 0) {
                                nidx = reinterpret_cast<fn_vf8_t>(vt[0xf8 / 8])(rev_item, np.ptr);
                            } else if (np.kind == 1 && np.ptr == rev_item) {
                                nidx = np.idx;
                            }
                            if (nidx != -1) {
                                const uint32_t ncnt = reinterpret_cast<fn_v108_t>(vt[0x108 / 8])(rev_item, nidx);
                                for (uint32_t k = 0; k < ncnt; ++k) {
                                    if (reinterpret_cast<fn_v110_t>(vt[0x110 / 8])(rev_item, nidx, k) == nidx) {
                                        const float rt = reinterpret_cast<fn_v120_t>(vt[0x120 / 8])(rev_item, nidx, k);
                                        if (rt < f_max) {
                                            rev_time = rt;
                                            const float rl = reinterpret_cast<fn_v118_t>(vt[0x118 / 8])(rev_item, nidx, k);
                                            uint8_t* n0 = reinterpret_cast<fn_v70_t>(vt[0x70 / 8])(rev_item, 0);
                                            const uint32_t f0c = *reinterpret_cast<const uint32_t*>(n0 + 0xc);
                                            float mul = f_mul2;
                                            if (((f0c >> 0x19) & 1u) == 0u) {
                                                mul = (alt_flg != 0 && (f0c & 0xff00u) == 0xa00u) ? f_alt_mul : f_mul1;
                                            }
                                            rev_len = mul * rl;
                                            if (*reinterpret_cast<void* const*>(n0 + 0x28) == rev_item) {
                                                bflag = static_cast<uint8_t>((f0c >> 5) & 7u);
                                            } else {
                                                bflag = static_cast<uint8_t>((f0c >> 0x1c) & 7u);
                                            }
                                            rev_tag = reinterpret_cast<fn_v128_t>(vt[0x128 / 8])(rev_item, nidx, k);
                                            found_uturn = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        if (!found_uturn) {
                            rev_item = nullptr;
                            rev_tag = 0;
                            rev_len = 0.0f;
                            rev_time = f_max;
                            if (np.kind == 0) {
                                const uint32_t f0c = *reinterpret_cast<const uint32_t*>(node_ptr + 0xc);
                                bflag = static_cast<uint8_t>(((dir == 0) ? (f0c >> 5) : (f0c >> 0x1c)) & 7u);
                            } else if (np.kind == 1) {
                                auto** vt = *reinterpret_cast<void***>(np.ptr);
                                uint8_t* n0 = reinterpret_cast<fn_v70_t>(vt[0x70 / 8])(np.ptr, 0);
                                const uint32_t f0c = *reinterpret_cast<const uint32_t*>(n0 + 0xc);
                                if (*reinterpret_cast<void* const*>(n0 + 0x28) == np.ptr) {
                                    bflag = static_cast<uint8_t>((f0c >> 5) & 7u);
                                } else {
                                    bflag = static_cast<uint8_t>((f0c >> 0x1c) & 7u);
                                }
                            }
                        }
                    }
                    (void)fast_ferry;

                    float costs[6]{};
                    int32_t extra[6]{};
                    if (fn_calc_cost(rg_raw, costs, extra, num_modes, u, u, rev_item, rev_tag, rev_time, p4_raw)) {
                        RgEdge60 e{};
                        e.target_node = static_cast<int32_t>((dir ^ 1u) + u * 2);
                        e.length      = rev_len;
                        e.flags       = bflag;
                        for (uint32_t m = 0; m < num_modes; ++m) {
                            e.costs[m] = costs[m];
                            e.extra[m] = extra[m];
                        }
                        for (uint32_t m = num_modes; m < 6; ++m) {
                            *reinterpret_cast<uint32_t*>(&e.costs[m]) = 0x7f7fffffu;
                            e.extra[m] = -1;
                        }
                        dir_edges[dir].push_back(e);
                    }
                }

                const size_t rel = static_cast<size_t>((u64 - lo) * 2);
                ch.counts[rel + 0] = static_cast<uint8_t>(dir_edges[0].size());
                ch.counts[rel + 1] = static_cast<uint8_t>(dir_edges[1].size());
                if (!dir_edges[0].empty()) ch.edges.insert(ch.edges.end(), dir_edges[0].begin(), dir_edges[0].end());
                if (!dir_edges[1].empty()) ch.edges.insert(ch.edges.end(), dir_edges[1].begin(), dir_edges[1].end());
            }
        };

        std::vector<std::thread> ts;
        ts.reserve(n_threads - 1);
        for (size_t t = 1; t < n_threads; ++t) ts.emplace_back(edge_worker, t);
        edge_worker(0);
        for (auto& th : ts) th.join();
    }
    const double t3 = now_ms();

    uint64_t total_edges = 0;
    std::vector<uint64_t> chunk_base(n_threads, 0);
    for (size_t t = 0; t < n_threads; ++t) {
        chunk_base[t] = total_edges;
        total_edges += chunks[t].edges.size();
    }

    edges_arr->size = 0;
    if (total_edges > 0) {
        if (!edges_arr->vtable->reserve(edges_arr, total_edges)) return;
        for (size_t t = 0; t < n_threads; ++t) {
            if (!chunks[t].edges.empty()) {
                std::memcpy(edges_arr->data + chunk_base[t],
                            chunks[t].edges.data(),
                            chunks[t].edges.size() * sizeof(RgEdge60));
            }
        }
        edges_arr->size = total_edges;
    }

    uint32_t* ranges = ranges_arr->data;
    for (size_t t = 0; t < n_threads; ++t) {
        const uint64_t lo = (num_pairs * t) / n_threads;
        const uint64_t hi = (num_pairs * (t + 1)) / n_threads;
        uint32_t cur = static_cast<uint32_t>(chunk_base[t]);
        const uint8_t* cnts = chunks[t].counts.data();
        for (uint64_t u = lo; u < hi; ++u) {
            const size_t rel = static_cast<size_t>((u - lo) * 2);
            const uint8_t c0 = cnts[rel + 0];
            const uint8_t c1 = cnts[rel + 1];
            ranges[u * 2 + 0] = (cur & 0xFFFFFFu) | (static_cast<uint32_t>(c0) << 24);
            cur += c0;
            ranges[u * 2 + 1] = (cur & 0xFFFFFFu) | (static_cast<uint32_t>(c1) << 24);
            cur += c1;
        }
    }
    const double t4 = now_ms();

    log_msg(SCS_LOG_TYPE_message,
            "ParallelRoadGraphBuild: %.1f ms (pairs=%.1f ms [%llu], pos=%.1f ms, edges_%zut=%.1f ms [%llu], commit=%.1f ms)",
            t4 - t0, t1 - t0, static_cast<unsigned long long>(num_pairs),
            t2 - t1, n_threads, t3 - t2, static_cast<unsigned long long>(total_edges), t4 - t3);
}

}
