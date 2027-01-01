#pragma once
#include "common.hpp"

namespace ets2opt {
std::atomic<bool> g_sector_prefetch_active{false};
std::mutex g_sector_prefetch_mutex;
std::unordered_map<std::string, std::vector<uint8_t>> g_sector_prefetch_map;

std::atomic<bool> g_sector_preparsed_active{false};
std::atomic<bool> g_in_parallel_sector_parse{false};
DWORD g_sector_preparsed_tid = 0;
std::unordered_map<const void*, uint8_t> g_sector_preparsed_results;

struct TlsPoolCache {
    void*   head  = nullptr;
    int64_t count = 0;
};
thread_local TlsPoolCache tl_stub_cache{};
thread_local TlsPoolCache tl_node_cache{};

static void tls_flush_pool(TlsPoolCache& c, uintptr_t rva_lock, uintptr_t rva_head, uintptr_t rva_cnt) noexcept {
    if (!c.head || c.count <= 0 || !g_exe_base) {
        c.head = nullptr;
        c.count = 0;
        return;
    }
    void* tail = c.head;
    while (*reinterpret_cast<void**>(tail) != nullptr) {
        tail = *reinterpret_cast<void**>(tail);
    }
    auto* lock = reinterpret_cast<SRWLOCK*>(g_exe_base + rva_lock);
    auto* head = reinterpret_cast<void**>(g_exe_base + rva_head);
    auto* cnt  = reinterpret_cast<int64_t*>(g_exe_base + rva_cnt);
    AcquireSRWLockExclusive(lock);
    *reinterpret_cast<void**>(tail) = *head;
    *head = c.head;
    *cnt -= c.count;
    ReleaseSRWLockExclusive(lock);
    c.head = nullptr;
    c.count = 0;
}

static void* tls_pop_batch(TlsPoolCache& c, int64_t batch_size, uint64_t elem_size,
                           uintptr_t rva_pool, uintptr_t rva_lock, uintptr_t rva_head, uintptr_t rva_cnt) noexcept {
    if (c.head) {
        void* p = c.head;
        c.head = *reinterpret_cast<void**>(p);
        --c.count;
        return p;
    }
    auto* lock = reinterpret_cast<SRWLOCK*>(g_exe_base + rva_lock);
    auto* head = reinterpret_cast<void**>(g_exe_base + rva_head);
    auto* cnt  = reinterpret_cast<int64_t*>(g_exe_base + rva_cnt);
    auto  grow = reinterpret_cast<fn_pool_grow_chunk_t>(g_exe_base + RVA_POOL_GROW_CHUNK);

    void*   local_head = nullptr;
    int64_t popped     = 0;

    AcquireSRWLockExclusive(lock);
    while (popped < batch_size) {
        void* cur = *head;
        if (!cur) {
            if (popped > 0) break;
            if (!grow(reinterpret_cast<void*>(g_exe_base + rva_pool), elem_size)) break;
            cur = *head;
            if (!cur) break;
        }
        *head = *reinterpret_cast<void**>(cur);
        *reinterpret_cast<void**>(cur) = local_head;
        local_head = cur;
        ++popped;
    }
    *cnt += popped;
    ReleaseSRWLockExclusive(lock);

    if (!local_head) return nullptr;
    void* res = local_head;
    c.head = *reinterpret_cast<void**>(local_head);
    c.count = popped - 1;
    return res;
}

int64_t* detour_stub_alloc(void* unused_rcx, int64_t uid, int64_t p3) {
    if (uid == 0) return nullptr;
    if (!g_in_parallel_sector_parse.load(std::memory_order_relaxed) || !g_exe_base) {
        return g_hook_stub_alloc.orig<fn_stub_alloc_t>()(unused_rcx, uid, p3);
    }
    auto* p = static_cast<int64_t*>(tls_pop_batch(
        tl_stub_cache, 512, 0x10,
        RVA_STUB_POOL_BASE, RVA_STUB_SRW_LOCK, RVA_STUB_FREELIST_HEAD, RVA_STUB_ALLOC_COUNT));
    if (!p) return nullptr;
    p[0] = uid;
    p[1] = p3;
    return p;
}

uint64_t* detour_node_alloc(void* unused_rcx, uint64_t uid) {
    (void)unused_rcx;
    uint64_t* p = nullptr;
    if (g_in_parallel_sector_parse.load(std::memory_order_relaxed)) {
        p = static_cast<uint64_t*>(tls_pop_batch(
            tl_node_cache, 256, 0x40,
            RVA_NODE_POOL_BASE, RVA_NODE_SRW_LOCK, RVA_NODE_FREELIST_HEAD, RVA_NODE_ALLOC_COUNT));
    } else {
        auto* lock = reinterpret_cast<SRWLOCK*>(g_exe_base + RVA_NODE_SRW_LOCK);
        auto* head = reinterpret_cast<void**>(g_exe_base + RVA_NODE_FREELIST_HEAD);
        auto* cnt  = reinterpret_cast<int64_t*>(g_exe_base + RVA_NODE_ALLOC_COUNT);
        auto  grow = reinterpret_cast<fn_pool_grow_chunk_t>(g_exe_base + RVA_POOL_GROW_CHUNK);
        AcquireSRWLockExclusive(lock);
        void* cur = *head;
        if (!cur) {
            if (grow(reinterpret_cast<void*>(g_exe_base + RVA_NODE_POOL_BASE), 0x40)) {
                cur = *head;
                if (cur) *head = *reinterpret_cast<void**>(cur);
                *cnt += 1;
            }
        } else {
            *head = *reinterpret_cast<void**>(cur);
            *cnt += 1;
        }
        ReleaseSRWLockExclusive(lock);
        p = static_cast<uint64_t*>(cur);
    }
    if (!p) return nullptr;
    p[0] = 0;
    p[1] = 0;
    std::memcpy(p + 2, reinterpret_cast<const void*>(g_exe_base + RVA_NODE_DEFAULT_QUAT), 16);
    p[4] = 0;
    p[5] = 0;
    if (uid == 0) {
        uid = reinterpret_cast<fn_gen_uid_t>(g_exe_base + RVA_GEN_UID)();
    }
    p[6] = uid;
    *reinterpret_cast<uint32_t*>(p + 7) = 0;
    return p;
}

std::atomic<double>   g_last_merge_ms{0.0};
std::atomic<uint64_t> g_last_merge_stubs{0};
std::atomic<uint64_t> g_last_merge_items{0};
std::atomic<uint64_t> g_last_merge_nodes{0};

uint8_t detour_file_read(void* file, void* dst, uint64_t len) {
    if (len == 0) return 1;
    if (file && dst && *reinterpret_cast<void* const*>(file) == g_memfile_vtbl_ptr) {
        auto* f = reinterpret_cast<uint64_t*>(file);
        if (f[0xf] == 1) {
            auto* chunk = *reinterpret_cast<uint64_t* const*>(f[0xe]);
            if (chunk && reinterpret_cast<void*>(chunk[0]) == g_memfile_chunk_vtbl_ptr) {
                const uint64_t cur  = f[5];
                const uint64_t blen = chunk[2];
                if (cur <= blen && len <= blen - cur) {
                    const uint8_t* src = reinterpret_cast<const uint8_t*>(chunk[1]) + cur;
                    if (len == 4) {
                        uint32_t v;
                        std::memcpy(&v, src, 4);
                        std::memcpy(dst, &v, 4);
                    } else if (len == 8) {
                        uint64_t v;
                        std::memcpy(&v, src, 8);
                        std::memcpy(dst, &v, 8);
                    } else {
                        std::memcpy(dst, src, static_cast<size_t>(len));
                    }
                    f[5] = cur + len;
                    return 1;
                }
                return 0;
            }
        }
    }
    return g_hook_file_read.orig<fn_file_read_t>()(file, dst, len);
}

void detour_prism_qsort(void** arr, uint64_t count, const void* cmp_ctx) {
    if (!arr || count < 2) return;
    if (count >= 16384 && cmp_ctx && g_exe_base) {
        const uintptr_t cmp_fn = reinterpret_cast<uintptr_t>(
            reinterpret_cast<void* const*>(cmp_ctx)[1]);
        size_t uid_off = 0;
        if (cmp_fn == g_exe_base + RVA_CMP_ITEM_UID) {
            uid_off = 0x40;
        } else if (cmp_fn == g_exe_base + RVA_CMP_NODE_UID) {
            uid_off = 0x30;
        }
        if (uid_off != 0) {
            struct KvPair {
                uint64_t uid;
                void*    ptr;
            };
            auto cmp_kv = [](const KvPair& x, const KvPair& y) noexcept {
                return x.uid < y.uid;
            };

            const size_t n = static_cast<size_t>(count);
            constexpr size_t kThreads = 8;

            uint64_t sample_first = *reinterpret_cast<const uint64_t*>(
                static_cast<const uint8_t*>(arr[0]) + uid_off);
            uint64_t diff_bits = 0;
            const size_t step = std::max<size_t>(1, n / 64);
            for (size_t i = step; i < n; i += step) {
                const uint64_t u = *reinterpret_cast<const uint64_t*>(
                    static_cast<const uint8_t*>(arr[i]) + uid_off);
                diff_bits |= (u ^ sample_first);
            }
            unsigned shift = 56;
            if (diff_bits != 0) {
                const unsigned msb = 63u - static_cast<unsigned>(__builtin_clzll(diff_bits));
                shift = (msb >= 7u) ? (msb - 7u) : 0u;
            }

            static thread_local std::vector<KvPair> tl_a;
            static thread_local std::vector<KvPair> tl_b;
            if (tl_a.size() < n) tl_a.resize(n);
            if (tl_b.size() < n) tl_b.resize(n);
            KvPair* a = tl_a.data();
            KvPair* b = tl_b.data();

            size_t bounds[kThreads + 1];
            for (size_t i = 0; i <= kThreads; ++i) bounds[i] = (n * i) / kThreads;

            uint32_t hist[kThreads][256]{};
            uint32_t cursor[kThreads][256]{};
            uint32_t bucket_off[256]{};
            uint32_t bucket_end[256]{};

            auto run_stage1 = [&](size_t tid) {
                const size_t lo = bounds[tid];
                const size_t hi = bounds[tid + 1];
                uint32_t* h = hist[tid];
                for (size_t i = lo; i < hi; ++i) {
                    void* p = arr[i];
                    const uint64_t u = *reinterpret_cast<const uint64_t*>(
                        static_cast<const uint8_t*>(p) + uid_off);
                    a[i].uid = u;
                    a[i].ptr = p;
                    ++h[(u >> shift) & 0xFFu];
                }
            };
            {
                std::vector<std::thread> ts;
                ts.reserve(kThreads - 1);
                for (size_t t = 1; t < kThreads; ++t) ts.emplace_back(run_stage1, t);
                run_stage1(0);
                for (auto& th : ts) th.join();
            }

            uint32_t running = 0;
            for (uint32_t bin = 0; bin < 256; ++bin) {
                bucket_off[bin] = running;
                for (size_t t = 0; t < kThreads; ++t) {
                    cursor[t][bin] = running;
                    running += hist[t][bin];
                }
                bucket_end[bin] = running;
            }

            auto run_stage2 = [&](size_t tid) {
                const size_t lo = bounds[tid];
                const size_t hi = bounds[tid + 1];
                uint32_t* c = cursor[tid];
                for (size_t i = lo; i < hi; ++i) {
                    const uint32_t bin = static_cast<uint32_t>((a[i].uid >> shift) & 0xFFu);
                    b[c[bin]++] = a[i];
                }
            };
            {
                std::vector<std::thread> ts;
                ts.reserve(kThreads - 1);
                for (size_t t = 1; t < kThreads; ++t) ts.emplace_back(run_stage2, t);
                run_stage2(0);
                for (auto& th : ts) th.join();
            }

            std::atomic<uint32_t> next_bin{0};
            auto run_stage3 = [&]() {
                for (;;) {
                    const uint32_t bin = next_bin.fetch_add(1, std::memory_order_relaxed);
                    if (bin >= 256) break;
                    const uint32_t lo = bucket_off[bin];
                    const uint32_t hi = bucket_end[bin];
                    if (hi <= lo) continue;
                    if (hi - lo > 1) {
                        std::sort(b + lo, b + hi, cmp_kv);
                    }
                    for (uint32_t i = lo; i < hi; ++i) {
                        arr[i] = b[i].ptr;
                    }
                }
            };
            {
                std::vector<std::thread> ts;
                ts.reserve(kThreads - 1);
                for (size_t t = 1; t < kThreads; ++t) ts.emplace_back(run_stage3);
                run_stage3();
                for (auto& th : ts) th.join();
            }
            return;
        }
    }
    g_hook_prism_qsort.orig<fn_prism_qsort_t>()(arr, count, cmp_ctx);
}

uint8_t detour_sector_load_one(void* sector, const char** map_base_path, int32_t sub_pass, uint8_t editor_flag) {
    if (g_sector_preparsed_active.load(std::memory_order_acquire) &&
        GetCurrentThreadId() == g_sector_preparsed_tid) {
        auto it = g_sector_preparsed_results.find(sector);
        if (it != g_sector_preparsed_results.end()) {
            return it->second;
        }
    }
    return g_hook_sector_one.orig<fn_sector_load_one_t>()(sector, map_base_path, sub_pass, editor_flag);
}

struct UidPtrHashMap {
    struct Slot {
        uint64_t uid;
        void*    ptr;
    };
    std::vector<Slot> slots;
    size_t mask = 0;

    static inline size_t hash_uid(uint64_t x) noexcept {
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
        x ^= (x >> 27);
        return static_cast<size_t>(x);
    }

    void build(void* const* arr, uint64_t count, size_t uid_offset) {
        size_t cap = 64;
        const size_t min_cap = static_cast<size_t>(count) * 2 + 16;
        while (cap < min_cap) cap <<= 1;
        slots.assign(cap, Slot{0, nullptr});
        mask = cap - 1;
        for (uint64_t i = 0; i < count; ++i) {
            void* p = arr[i];
            if (!p) continue;
            const uint64_t uid = *reinterpret_cast<const uint64_t*>(static_cast<const uint8_t*>(p) + uid_offset);
            size_t idx = hash_uid(uid) & mask;
            while (slots[idx].ptr != nullptr) {
                idx = (idx + 1) & mask;
            }
            slots[idx].uid = uid;
            slots[idx].ptr = p;
        }
    }

    inline void* find(uint64_t uid) const noexcept {
        if (slots.empty()) return nullptr;
        size_t idx = hash_uid(uid) & mask;
        for (;;) {
            const Slot& s = slots[idx];
            if (s.ptr == nullptr) return nullptr;
            if (s.uid == uid) return s.ptr;
            idx = (idx + 1) & mask;
        }
    }
};

uint64_t detour_map_sector_merge(PrismArray<void*>* merged_items, PrismArray<void*>* merged_nodes,
                                 PrismArray<void*>* new_items,    PrismArray<void*>* new_nodes,
                                 PrismArray<void*>* old_items,    PrismArray<void*>* old_nodes) {
    if (!merged_items || !merged_nodes || !new_items || !new_nodes || !old_items || !old_nodes || !g_exe_base ||
        (new_items->size + new_nodes->size) < 16384) {
        const double t0 = now_ms();
        const uint64_t r = g_hook_sector_merge.orig<fn_map_sector_merge_t>()(
            merged_items, merged_nodes, new_items, new_nodes, old_items, old_nodes);
        g_last_merge_ms.store(now_ms() - t0, std::memory_order_relaxed);
        g_last_merge_stubs.store(0, std::memory_order_relaxed);
        g_last_merge_items.store(merged_items ? merged_items->size : 0, std::memory_order_relaxed);
        g_last_merge_nodes.store(merged_nodes ? merged_nodes->size : 0, std::memory_order_relaxed);
        return r;
    }

    const double t0 = now_ms();
    auto log_err = reinterpret_cast<fn_log_error_fmt_t>(g_exe_base + RVA_LOG_ERROR_FMT);

    const uint64_t add_items = new_items->size + old_items->size;
    if (add_items != 0) {
        const uint64_t req = merged_items->size + add_items;
        if (req > merged_items->capacity && merged_items->vtable && merged_items->vtable->reserve) {
            merged_items->vtable->reserve(merged_items, req);
        }
    }

    {
        void** it_old  = old_items->data;
        void** end_old = it_old + old_items->size;
        void** it_new  = new_items->data;
        void** end_new = it_new + new_items->size;
        uint64_t w     = merged_items->size;

        while (it_old != end_old || it_new != end_new) {
            const uint64_t u_old = (it_old != end_old)
                ? *reinterpret_cast<const uint64_t*>(static_cast<const uint8_t*>(*it_old) + 0x40)
                : ~0ULL;
            const uint64_t u_new = (it_new != end_new)
                ? *reinterpret_cast<const uint64_t*>(static_cast<const uint8_t*>(*it_new) + 0x40)
                : ~0ULL;

            if (u_old == u_new) {
                merged_items->size = 0;
                merged_nodes->size = 0;
                log_err(reinterpret_cast<const void*>(g_exe_base + RVA_STR_DUP_ITEM_UID));
                return 0;
            }
            if (u_new < u_old) {
                merged_items->data[w++] = *it_new++;
            } else {
                merged_items->data[w++] = *it_old++;
            }
        }
        merged_items->size = w;
    }

    UidPtrHashMap item_map;
    if (new_nodes->size > 0 && merged_items->size > 0) {
        item_map.build(merged_items->data, merged_items->size, 0x40);
    }

    void*   stub_free_head = nullptr;
    void**  stub_free_tail = nullptr;
    int64_t stub_free_cnt  = 0;

    void*   node_free_head = nullptr;
    void**  node_free_tail = nullptr;
    int64_t node_free_cnt  = 0;

    auto queue_stub = [&](void* p) noexcept {
        *reinterpret_cast<void**>(p) = stub_free_head;
        if (!stub_free_tail) stub_free_tail = reinterpret_cast<void**>(p);
        stub_free_head = p;
        ++stub_free_cnt;
    };

    auto queue_node = [&](void* p) noexcept {
        *reinterpret_cast<void**>(p) = node_free_head;
        if (!node_free_tail) node_free_tail = reinterpret_cast<void**>(p);
        node_free_head = p;
        ++node_free_cnt;
    };

    auto resolve_node_item = [&](uint8_t* dst_node, uint64_t* stub, size_t field_off,
                                 uint32_t clear_mask, uint32_t shift) noexcept {
        void* item = item_map.find(*stub);
        uint32_t flags = *reinterpret_cast<uint32_t*>(dst_node + 0x38) & clear_mask;
        if (item) {
            *reinterpret_cast<void**>(dst_node + field_off) = item;
            const uint32_t itype = *reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(item) + 10);
            flags |= (itype << shift);
        } else {
            *reinterpret_cast<void**>(dst_node + field_off) = nullptr;
        }
        *reinterpret_cast<uint32_t*>(dst_node + 0x38) = flags;
        queue_stub(stub);
    };

    const uint64_t add_nodes = new_nodes->size + old_nodes->size;
    if (add_nodes != 0) {
        const uint64_t req = merged_nodes->size + add_nodes;
        if (req > merged_nodes->capacity && merged_nodes->vtable && merged_nodes->vtable->reserve) {
            merged_nodes->vtable->reserve(merged_nodes, req);
        }
    }

    {
        void** it_old  = old_nodes->data;
        void** end_old = it_old + old_nodes->size;
        void** it_new  = new_nodes->data;
        void** end_new = it_new + new_nodes->size;
        uint64_t w     = merged_nodes->size;

        while (it_old != end_old || it_new != end_new) {
            const uint64_t u_old = (it_old != end_old)
                ? *reinterpret_cast<const uint64_t*>(static_cast<const uint8_t*>(*it_old) + 0x30)
                : ~0ULL;
            const uint64_t u_new = (it_new != end_new)
                ? *reinterpret_cast<const uint64_t*>(static_cast<const uint8_t*>(*it_new) + 0x30)
                : ~0ULL;

            if (u_old < u_new) {
                merged_nodes->data[w++] = *it_old++;
                continue;
            }

            uint8_t* kept = nullptr;
            if (u_old == u_new) {
                auto* src = static_cast<uint8_t*>(*it_new);
                auto* dst = static_cast<uint8_t*>(*it_old);
                std::memcpy(dst, src, 0x20);
                merged_nodes->data[w++] = dst;
                kept = dst;

                if (auto* stub_fwd = *reinterpret_cast<uint64_t**>(src + 0x28)) {
                    resolve_node_item(dst, stub_fwd, 0x28, 0xfc0fffffu, 20);
                }
                if (auto* stub_bwd = *reinterpret_cast<uint64_t**>(src + 0x20)) {
                    resolve_node_item(dst, stub_bwd, 0x20, 0x03ffffffu, 26);
                }
                if (src) queue_node(src);
                *it_new = nullptr;
                ++it_old;
                ++it_new;
            } else {
                auto* node = static_cast<uint8_t*>(*it_new);
                merged_nodes->data[w++] = node;
                kept = node;

                if (auto* stub_fwd = *reinterpret_cast<uint64_t**>(node + 0x28)) {
                    resolve_node_item(node, stub_fwd, 0x28, 0xfc0fffffu, 20);
                }
                if (auto* stub_bwd = *reinterpret_cast<uint64_t**>(node + 0x20)) {
                    resolve_node_item(node, stub_bwd, 0x20, 0x03ffffffu, 26);
                }
                ++it_new;
            }

            while (it_new != end_new) {
                auto* dup = static_cast<uint8_t*>(*it_new);
                if (*reinterpret_cast<const uint64_t*>(dup + 0x30) != u_new) break;

                if (auto* stub_fwd = *reinterpret_cast<uint64_t**>(dup + 0x28)) {
                    void* existing_fwd = *reinterpret_cast<void**>(kept + 0x28);
                    if (!existing_fwd) {
                        void* item = item_map.find(*stub_fwd);
                        if (item) {
                            *reinterpret_cast<void**>(kept + 0x28) = item;
                            const uint32_t itype = *reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(item) + 10);
                            *reinterpret_cast<uint32_t*>(kept + 0x38) =
                                (itype << 20) | (*reinterpret_cast<uint32_t*>(kept + 0x38) & 0xfc0fffffu);
                        }
                    } else if (*stub_fwd != *reinterpret_cast<const uint64_t*>(static_cast<const uint8_t*>(existing_fwd) + 0x40)) {
                        log_err(reinterpret_cast<const void*>(g_exe_base + RVA_STR_DUP_NODE_ITEM),
                                *reinterpret_cast<const uint64_t*>(kept + 0x30));
                    }
                    queue_stub(stub_fwd);
                }

                if (auto* stub_bwd = *reinterpret_cast<uint64_t**>(dup + 0x20)) {
                    void* existing_bwd = *reinterpret_cast<void**>(kept + 0x20);
                    if (!existing_bwd) {
                        void* item = item_map.find(*stub_bwd);
                        if (item) {
                            *reinterpret_cast<void**>(kept + 0x20) = item;
                            const uint32_t itype = *reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(item) + 10);
                            *reinterpret_cast<uint32_t*>(kept + 0x38) =
                                (itype << 26) | (*reinterpret_cast<uint32_t*>(kept + 0x38) & 0x03ffffffu);
                        }
                    } else if (*stub_bwd != *reinterpret_cast<const uint64_t*>(static_cast<const uint8_t*>(existing_bwd) + 0x40)) {
                        log_err(reinterpret_cast<const void*>(g_exe_base + RVA_STR_DUP_NODE_ITEM),
                                *reinterpret_cast<const uint64_t*>(kept + 0x30));
                    }
                    queue_stub(stub_bwd);
                }

                if (dup) queue_node(dup);
                ++it_new;
            }
        }
        merged_nodes->size = w;
    }

    item_map.slots.clear();
    item_map.slots.shrink_to_fit();

    if (new_items->size > 0 && merged_nodes->size > 0) {
        UidPtrHashMap node_map;
        node_map.build(merged_nodes->data, merged_nodes->size, 0x30);

        using fn_node_cnt_t = uint64_t (*)(void* item);
        using fn_node_get_t = uint64_t* (*)(void* item, uint64_t idx);
        using fn_node_set_t = void (*)(void* item, uint64_t idx, void* node);

        const size_t n_items = static_cast<size_t>(new_items->size);
        const size_t n_threads = (n_items >= 16384) ? 8 : 1;
        struct LocalStubChain {
            void*   head = nullptr;
            void**  tail = nullptr;
            int64_t cnt  = 0;
        };
        LocalStubChain chains[8]{};

        auto worker = [&](size_t tid) {
            const size_t lo = (n_items * tid) / n_threads;
            const size_t hi = (n_items * (tid + 1)) / n_threads;
            LocalStubChain& ch = chains[tid];
            void* const* items = new_items->data;
            for (size_t i = lo; i < hi; ++i) {
                void* item = items[i];
                void** vtbl = *reinterpret_cast<void***>(item);
                const uint64_t ncnt = reinterpret_cast<fn_node_cnt_t>(vtbl[0x68 / 8])(item);
                if (ncnt == 0) continue;
                auto get_fn = reinterpret_cast<fn_node_get_t>(vtbl[0x70 / 8]);
                auto set_fn = reinterpret_cast<fn_node_set_t>(vtbl[0xa0 / 8]);
                for (uint64_t k = 0; k < ncnt; ++k) {
                    uint64_t* stub = get_fn(item, k);
                    if (!stub) continue;
                    void* node = node_map.find(*stub);
                    if (node) {
                        set_fn(item, k, node);
                    }
                    *reinterpret_cast<void**>(stub) = ch.head;
                    if (!ch.tail) ch.tail = reinterpret_cast<void**>(stub);
                    ch.head = stub;
                    ++ch.cnt;
                }
            }
        };

        if (n_threads > 1) {
            std::vector<std::thread> ts;
            ts.reserve(n_threads - 1);
            for (size_t t = 1; t < n_threads; ++t) ts.emplace_back(worker, t);
            worker(0);
            for (auto& th : ts) th.join();
        } else {
            worker(0);
        }
        for (size_t t = 0; t < n_threads; ++t) {
            if (chains[t].cnt > 0) {
                *chains[t].tail = stub_free_head;
                if (!stub_free_tail) stub_free_tail = chains[t].tail;
                stub_free_head = chains[t].head;
                stub_free_cnt += chains[t].cnt;
            }
        }
    }

    if (stub_free_cnt > 0) {
        auto* lock = reinterpret_cast<SRWLOCK*>(g_exe_base + RVA_STUB_SRW_LOCK);
        auto* head = reinterpret_cast<void**>(g_exe_base + RVA_STUB_FREELIST_HEAD);
        auto* cnt  = reinterpret_cast<int64_t*>(g_exe_base + RVA_STUB_ALLOC_COUNT);
        AcquireSRWLockExclusive(lock);
        *stub_free_tail = *head;
        *head = stub_free_head;
        *cnt -= stub_free_cnt;
        ReleaseSRWLockExclusive(lock);
    }
    if (node_free_cnt > 0) {
        auto* lock = reinterpret_cast<SRWLOCK*>(g_exe_base + RVA_NODE_SRW_LOCK);
        auto* head = reinterpret_cast<void**>(g_exe_base + RVA_NODE_FREELIST_HEAD);
        auto* cnt  = reinterpret_cast<int64_t*>(g_exe_base + RVA_NODE_ALLOC_COUNT);
        AcquireSRWLockExclusive(lock);
        *node_free_tail = *head;
        *head = node_free_head;
        *cnt -= node_free_cnt;
        ReleaseSRWLockExclusive(lock);
    }

    g_last_merge_ms.store(now_ms() - t0, std::memory_order_relaxed);
    g_last_merge_stubs.store(static_cast<uint64_t>(stub_free_cnt), std::memory_order_relaxed);
    g_last_merge_items.store(merged_items->size, std::memory_order_relaxed);
    g_last_merge_nodes.store(merged_nodes->size, std::memory_order_relaxed);
    return 1;
}

uint64_t detour_map_sector_load(void* sector_mgr, const char** map_base_path, int32_t pass, void* sector_arr_opt) {
    if (!sector_mgr || !map_base_path || !*map_base_path || (pass != 1 && pass != 2) ||
        !g_file_read || !g_file_size || !g_memfile_create) {
        return g_hook_map_sectors.orig<fn_map_sector_load_t>()(sector_mgr, map_base_path, pass, sector_arr_opt);
    }

    auto* arr = reinterpret_cast<PrismArray<uint8_t*>*>(
        sector_arr_opt ? sector_arr_opt : (static_cast<uint8_t*>(sector_mgr) + 0x10));
    if (!arr || !arr->data || arr->size < 4) {
        return g_hook_map_sectors.orig<fn_map_sector_load_t>()(sector_mgr, map_base_path, pass, sector_arr_opt);
    }

    const double t0 = now_ms();
    const char* base_path = *map_base_path;
    std::vector<std::string> paths;
    paths.reserve(static_cast<size_t>(arr->size) * (pass == 2 ? 3u : 1u));

    std::vector<uint8_t*> valid_sectors;
    valid_sectors.reserve(static_cast<size_t>(arr->size));

    auto push_path = [&](int32_t sx, int32_t sy, const char* ext) {
        char buf[320];
        const int n = std::snprintf(buf, sizeof(buf), "%s/sec%+05d%+05d%s", base_path, sx, sy, ext);
        if (n > 0 && static_cast<size_t>(n) < sizeof(buf)) {
            paths.emplace_back(buf, static_cast<size_t>(n));
        }
    };

    for (uint64_t i = 0; i < arr->size; ++i) {
        uint8_t* s = arr->data[i];
        if (!s || ((*reinterpret_cast<const uint32_t*>(s + 0x10) >> 29) & 1u) != 0) continue;
        valid_sectors.push_back(s);
        const int32_t sx = *reinterpret_cast<const int32_t*>(s + 0x24);
        const int32_t sy = *reinterpret_cast<const int32_t*>(s + 0x28);
        if (pass == 1) {
            push_path(sx, sy, ".base");
        } else {
            push_path(sx, sy, ".aux");
            if (*reinterpret_cast<const uint32_t*>(s + 0x1fc) >= 0x351u) {
                push_path(sx, sy, ".data");
            }
            push_path(sx, sy, ".snd");
        }
    }

    if (paths.empty()) {
        return g_hook_map_sectors.orig<fn_map_sector_load_t>()(sector_mgr, map_base_path, pass, sector_arr_opt);
    }

    unsigned hw = std::thread::hardware_concurrency();
    if (hw < 2) hw = 2;
    if (hw > 8) hw = 8;
    const uint32_t num_threads = static_cast<uint32_t>(
        std::min<size_t>(paths.size(), static_cast<size_t>(hw)));

    std::vector<std::vector<uint8_t>> results(paths.size());
    std::atomic<size_t> next_idx{0};
    std::atomic<uint64_t> total_bytes{0};
    std::atomic<uint32_t> ok_files{0};

    std::vector<std::thread> workers;
    workers.reserve(num_threads);
    for (uint32_t t = 0; t < num_threads; ++t) {
        workers.emplace_back([&]() {
            using fn_dtor_t = void (*)(void*, int);
            for (;;) {
                const size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                if (idx >= paths.size()) break;
                const char* p = paths[idx].c_str();
                void* f = nullptr;
                g_hook_fileopen.orig<fn_file_open_t>()(&f, &p, 0, 1);
                if (!f) continue;
                const uint64_t sz = g_file_size(f);
                if (sz > 0 && sz <= 128ULL * 1024 * 1024) {
                    std::vector<uint8_t> buf(static_cast<size_t>(sz));
                    if (g_file_read(f, buf.data(), sz) != 0) {
                        results[idx] = std::move(buf);
                        total_bytes.fetch_add(sz, std::memory_order_relaxed);
                        ok_files.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                void** vtbl = *reinterpret_cast<void***>(f);
                if (vtbl && vtbl[0]) {
                    reinterpret_cast<fn_dtor_t>(vtbl[0])(f, 1);
                }
            }
        });
    }
    for (auto& w : workers) w.join();
    const double t_pref = now_ms() - t0;

    {
        std::lock_guard<std::mutex> lock(g_sector_prefetch_mutex);
        g_sector_prefetch_map.clear();
        g_sector_prefetch_map.reserve(ok_files.load(std::memory_order_relaxed) * 2 + 16);
        for (size_t i = 0; i < paths.size(); ++i) {
            if (!results[i].empty()) {
                g_sector_prefetch_map.emplace(std::move(paths[i]), std::move(results[i]));
            }
        }
    }
    g_sector_prefetch_active.store(true, std::memory_order_release);

    double t_parse = 0.0;
    uint32_t parse_threads = 0;
    const uint8_t editor_flag = *reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(sector_mgr) + 0xd8);
    if (g_hook_sector_one.installed && editor_flag == 0 && valid_sectors.size() >= 8) {
        const double tp0 = now_ms();
        parse_threads = 1;
        auto orig_one = g_hook_sector_one.orig<fn_sector_load_one_t>();

        g_sector_preparsed_results.clear();
        g_sector_preparsed_results.reserve(valid_sectors.size() * 2 + 16);
        g_in_parallel_sector_parse.store(true, std::memory_order_release);
        for (size_t idx = 0; idx < valid_sectors.size(); ++idx) {
            uint8_t* s = valid_sectors[idx];
            uint8_t ok = orig_one(s, map_base_path, pass, 0);
            if (ok && pass == 2) {
                ok = orig_one(s, map_base_path, 3, 0);
                if (ok) {
                    ok = orig_one(s, map_base_path, 4, 0);
                }
            }
            g_sector_preparsed_results.emplace(s, ok);
        }
        tls_flush_pool(tl_stub_cache, RVA_STUB_SRW_LOCK, RVA_STUB_FREELIST_HEAD, RVA_STUB_ALLOC_COUNT);
        tls_flush_pool(tl_node_cache, RVA_NODE_SRW_LOCK, RVA_NODE_FREELIST_HEAD, RVA_NODE_ALLOC_COUNT);
        g_in_parallel_sector_parse.store(false, std::memory_order_release);
        t_parse = now_ms() - tp0;

        g_sector_preparsed_tid = GetCurrentThreadId();
        g_sector_preparsed_active.store(true, std::memory_order_release);
    }

    g_last_merge_ms.store(0.0, std::memory_order_relaxed);
    const double t_orig0 = now_ms();
    const uint64_t ret = g_hook_map_sectors.orig<fn_map_sector_load_t>()(sector_mgr, map_base_path, pass, sector_arr_opt);
    const double t_orig = now_ms() - t_orig0;

    g_sector_preparsed_active.store(false, std::memory_order_release);
    g_sector_preparsed_results.clear();

    g_sector_prefetch_active.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(g_sector_prefetch_mutex);
        g_sector_prefetch_map.clear();
    }

    const double t_merge = g_last_merge_ms.load(std::memory_order_relaxed);
    const double t_rest  = (t_orig > t_merge) ? (t_orig - t_merge) : 0.0;
    log_msg(SCS_LOG_TYPE_message,
            "MapSectorLoad (pass=%d): prefetch=%.1f ms (%u/%zu files, %.1f MB, %ut), parse=%.1f ms [%ut], merge=%.1f ms (%llu items, %llu nodes, %llu stubs), sort+fixup=%.1f ms, total=%.1f ms",
            pass, t_pref, ok_files.load(std::memory_order_relaxed), paths.size(),
            static_cast<double>(total_bytes.load(std::memory_order_relaxed)) / (1024.0 * 1024.0),
            num_threads, t_parse, parse_threads, t_merge,
            static_cast<unsigned long long>(g_last_merge_items.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_last_merge_nodes.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_last_merge_stubs.load(std::memory_order_relaxed)),
            t_rest, now_ms() - t0);
    return ret;
}

}
