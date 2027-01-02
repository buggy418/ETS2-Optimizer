#pragma once
#include "common.hpp"
#include "map_sectors.hpp"

namespace ets2opt {
struct NavInternCache {
    static constexpr uint64_t EMPTY_KEY = ~0ULL;
    struct Slot {
        uint64_t key = EMPTY_KEY;
        uint16_t idx = 0;
    };

    const PrismArray<NavCost>* tracked_arr = nullptr;
    uint64_t tracked_size = 0;
    std::vector<Slot> slots;
    size_t mask = 0;

    std::atomic<uint64_t> hits{0};
    std::atomic<uint64_t> misses{0};

    static inline uint64_t mix64(uint64_t x) noexcept {
        x ^= x >> 30;
        x *= 0xbf58476d1ce4e5b9ULL;
        x ^= x >> 27;
        x *= 0x94d049bb133111ebULL;
        x ^= x >> 31;
        return x;
    }

    void rehash(size_t new_cap) {
        std::vector<Slot> old = std::move(slots);
        slots.assign(new_cap, Slot{});
        mask = new_cap - 1;
        for (const auto& s : old) {
            if (s.key != EMPTY_KEY) {
                size_t p = static_cast<size_t>(mix64(s.key)) & mask;
                while (slots[p].key != EMPTY_KEY) p = (p + 1) & mask;
                slots[p] = s;
            }
        }
    }

    void rebuild_from(const PrismArray<NavCost>* arr) {
        tracked_arr = arr;
        tracked_size = arr->size;
        size_t cap = 4096;
        while (cap < arr->size * 2) cap <<= 1;
        slots.assign(cap, Slot{});
        mask = cap - 1;
        for (uint64_t i = 0; i < arr->size; ++i) {
            uint64_t k = arr->data[i].pack();
            size_t p = static_cast<size_t>(mix64(k)) & mask;
            while (slots[p].key != EMPTY_KEY && slots[p].key != k) p = (p + 1) & mask;
            if (slots[p].key == EMPTY_KEY) {
                slots[p] = Slot{k, static_cast<uint16_t>(i)};
            }
        }
    }

    uint16_t intern(PrismArray<NavCost>* arr, const NavCost* key) {
        if (arr != tracked_arr || arr->size != tracked_size || slots.empty()) {
            rebuild_from(arr);
        }

        const uint64_t k = key->pack();
        size_t p = static_cast<size_t>(mix64(k)) & mask;
        while (slots[p].key != EMPTY_KEY) {
            if (slots[p].key == k) {
                uint16_t idx = slots[p].idx;
                if (idx < arr->size && arr->data[idx].pack() == k) {
                    hits.fetch_add(1, std::memory_order_relaxed);
                    return idx;
                }
                rebuild_from(arr);
                return intern(arr, key);
            }
            p = (p + 1) & mask;
        }

        uint64_t new_idx = arr->size;
        g_navcost_append(arr, key);
        tracked_size = arr->size;
        misses.fetch_add(1, std::memory_order_relaxed);

        if ((tracked_size + 1) * 10 >= slots.size() * 7) {
            rehash(slots.size() << 1);
            p = static_cast<size_t>(mix64(k)) & mask;
            while (slots[p].key != EMPTY_KEY) p = (p + 1) & mask;
        }
        slots[p] = Slot{k, static_cast<uint16_t>(new_idx)};
        return static_cast<uint16_t>(new_idx);
    }

    void reset() {
        tracked_arr = nullptr;
        tracked_size = 0;
        slots.clear();
        mask = 0;
    }
};

NavInternCache g_intern_cache;
std::mutex g_intern_mutex;

uint64_t detour_navcost_intern(PrismArray<NavCost>* arr, const NavCost* key) {
    if (!arr || !key) {
        return g_hook_intern.orig<fn_navcost_intern_t>()(arr, key);
    }
    std::lock_guard<std::mutex> lock(g_intern_mutex);
    return static_cast<uint64_t>(g_intern_cache.intern(arr, key));
}

void detour_navcost_sortremap(PrismArray<NavCost>* arr, PrismArray<uint16_t>* out_remap) {
    if (!arr || !out_remap) {
        g_hook_sort.orig<fn_navcost_sort_t>()(arr, out_remap);
        return;
    }

    const uint64_t n = arr->size;
    if (n > 65535) {
        g_hook_sort.orig<fn_navcost_sort_t>()(arr, out_remap);
        return;
    }

    const double t0 = now_ms();
    out_remap->size = 0;
    if (n == 0) return;

    if (out_remap->capacity < n) {
        if (!out_remap->vtable || !out_remap->vtable->reserve ||
            !out_remap->vtable->reserve(out_remap, n)) {
            g_hook_sort.orig<fn_navcost_sort_t>()(arr, out_remap);
            return;
        }
    }

    struct Entry {
        NavCost val;
        uint16_t orig_idx;
    };

    std::vector<Entry> items(static_cast<size_t>(n));
    for (uint64_t i = 0; i < n; ++i) {
        items[static_cast<size_t>(i)] = Entry{arr->data[i], static_cast<uint16_t>(i)};
    }

    std::stable_sort(items.begin(), items.end(), [](const Entry& x, const Entry& y) {
        if (x.val.a != y.val.a) return x.val.a < y.val.a;
        if (x.val.b != y.val.b) return x.val.b < y.val.b;
        return x.val.c < y.val.c;
    });

    for (uint64_t new_idx = 0; new_idx < n; ++new_idx) {
        const auto& e = items[static_cast<size_t>(new_idx)];
        arr->data[new_idx] = e.val;
        out_remap->data[e.orig_idx] = static_cast<uint16_t>(new_idx);
    }
    out_remap->size = n;

    {
        std::lock_guard<std::mutex> lock(g_intern_mutex);
        g_intern_cache.reset();
    }

    log_msg(SCS_LOG_TYPE_message,
            "NavCostSortRemap (O(N log N)): sorted %llu entries in %.2f ms",
            static_cast<unsigned long long>(n), now_ms() - t0);
}

void detour_navcache_path(void* rcx, PrismString* out_path, const uint8_t* sha256, void* r9) {
    g_hook_navpath.orig<fn_navcache_path_t>()(rcx, out_path, sha256, r9);

    if (!out_path || !out_path->data || !sha256 || !g_string_insert) return;
    const uint32_t len = out_path->len;
    if (len <= 9) return;
    if (std::memcmp(out_path->data + len - 9, ".navcache", 9) != 0) return;

    if (std::strstr(out_path->data, "preview_") != nullptr) return;

    char tag[32];
    std::snprintf(tag, sizeof(tag), "_%02x%02x%02x%02x%02x%02x%02x%02x.navcache",
                  sha256[0], sha256[1], sha256[2], sha256[3],
                  sha256[4], sha256[5], sha256[6], sha256[7]);

    const char* tag_ptr = tag;
    g_string_insert(out_path, &tag_ptr, len - 9, 0, ~0ULL);
}

thread_local bool g_in_navcache_load = false;

struct NavCacheRamSlot {
    char path[512]{};
    uint8_t static_digest[32]{};
    bool has_static_digest = false;
    std::vector<uint8_t> data;
    uint64_t use_tick = 0;
};

constexpr size_t NAVCACHE_RAM_SLOTS = 2;
constexpr uint64_t NAVCACHE_MAX_BYTES = 512ULL * 1024ULL * 1024ULL;
NavCacheRamSlot g_ram_slots[NAVCACHE_RAM_SLOTS];
uint64_t g_ram_tick = 0;
std::mutex g_ram_mutex;

struct StaticMapHashCache {
    bool valid = false;
    const void* map_ptr = nullptr;
    const void* road_graph_ptr = nullptr;
    uint8_t digest[32]{};
};

StaticMapHashCache g_static_map_hash;
std::mutex g_static_hash_mutex;

void** detour_file_open(void** out_file, const char** path_ptr, int32_t mode, uint32_t flags) {
    if (g_sector_prefetch_active.load(std::memory_order_acquire) && mode == 0 &&
        path_ptr && *path_ptr && g_memfile_create) {
        std::lock_guard<std::mutex> lock(g_sector_prefetch_mutex);
        auto it = g_sector_prefetch_map.find(*path_ptr);
        if (it != g_sector_prefetch_map.end() && !it->second.empty()) {
            return g_memfile_create(out_file, it->second.data(), it->second.size(), path_ptr);
        }
    }

    if (!g_in_navcache_load || mode != 0 || !path_ptr || !*path_ptr ||
        !g_file_size || !g_file_read || !g_memfile_create) {
        return g_hook_fileopen.orig<fn_file_open_t>()(out_file, path_ptr, mode, flags);
    }

    const char* path = *path_ptr;
    const size_t plen = std::strlen(path);
    if (plen < 9 || std::memcmp(path + plen - 9, ".navcache", 9) != 0) {
        return g_hook_fileopen.orig<fn_file_open_t>()(out_file, path_ptr, mode, flags);
    }

    void* disk_file = nullptr;
    g_hook_fileopen.orig<fn_file_open_t>()(&disk_file, path_ptr, mode, flags);
    if (!disk_file) {
        *out_file = nullptr;
        return out_file;
    }

    const uint64_t fsize = g_file_size(disk_file);
    if (fsize == 0 || fsize > NAVCACHE_MAX_BYTES) {
        *out_file = disk_file;
        return out_file;
    }

    std::lock_guard<std::mutex> lock(g_ram_mutex);
    ++g_ram_tick;

    for (size_t i = 0; i < NAVCACHE_RAM_SLOTS; ++i) {
        if (g_ram_slots[i].data.size() == fsize &&
            std::strcmp(g_ram_slots[i].path, path) == 0) {
            g_ram_slots[i].use_tick = g_ram_tick;
            using dtor_t = void (*)(void*, int);
            auto vtbl = *reinterpret_cast<void***>(disk_file);
            reinterpret_cast<dtor_t>(vtbl[0])(disk_file, 1);

            void* mem_file = nullptr;
            g_memfile_create(&mem_file, g_ram_slots[i].data.data(), fsize, path_ptr);
            if (mem_file) {
                log_msg(SCS_LOG_TYPE_message,
                        "NavCacheRamBuffer: RAM-LRU HIT (%llu MB, 0 ms disk I/O)",
                        static_cast<unsigned long long>(fsize / (1024 * 1024)));
                *out_file = mem_file;
                return out_file;
            }
            return g_hook_fileopen.orig<fn_file_open_t>()(out_file, path_ptr, mode, flags);
        }
    }

    size_t victim = 0;
    for (size_t i = 1; i < NAVCACHE_RAM_SLOTS; ++i) {
        if (g_ram_slots[i].use_tick < g_ram_slots[victim].use_tick) victim = i;
    }

    const double t0 = now_ms();
    auto& slot = g_ram_slots[victim];
    slot.path[0] = '\0';
    slot.data.resize(static_cast<size_t>(fsize));
    uint8_t ok = g_file_read(disk_file, slot.data.data(), fsize);

    using dtor_t = void (*)(void*, int);
    auto vtbl = *reinterpret_cast<void***>(disk_file);
    reinterpret_cast<dtor_t>(vtbl[0])(disk_file, 1);

    if (!ok) {
        slot.data.clear();
        return g_hook_fileopen.orig<fn_file_open_t>()(out_file, path_ptr, mode, flags);
    }

    std::snprintf(slot.path, sizeof(slot.path), "%s", path);
    {
        std::lock_guard<std::mutex> hlock(g_static_hash_mutex);
        if (g_static_map_hash.valid) {
            std::memcpy(slot.static_digest, g_static_map_hash.digest, 32);
            slot.has_static_digest = true;
        } else {
            slot.has_static_digest = false;
        }
    }
    slot.use_tick = g_ram_tick;

    void* mem_file = nullptr;
    g_memfile_create(&mem_file, slot.data.data(), fsize, path_ptr);
    if (!mem_file) {
        slot.path[0] = '\0';
        slot.data.clear();
        return g_hook_fileopen.orig<fn_file_open_t>()(out_file, path_ptr, mode, flags);
    }

    log_msg(SCS_LOG_TYPE_message,
            "NavCacheRamBuffer: bulk-read %llu MB in %.1f ms -> mem_file_t",
            static_cast<unsigned long long>(fsize / (1024 * 1024)), now_ms() - t0);
    *out_file = mem_file;
    return out_file;
}

#pragma pack(push, 1)
struct DiskCompanyNavRec {
    uint64_t uid;
    uint16_t dist;
    uint16_t cost_idx;
};
struct DiskFerryNavRec {
    uint64_t uid;
    uint16_t dist;
    uint16_t extra;
    uint16_t cost_idx;
};
#pragma pack(pop)
static_assert(sizeof(DiskCompanyNavRec) == 12, "DiskCompanyNavRec must be 12 bytes");
static_assert(sizeof(DiskFerryNavRec) == 14, "DiskFerryNavRec must be 14 bytes");

struct CompanyNavEdge {
    void* target_nav_obj;
    uint16_t dist;
    uint16_t cost_idx;
    uint32_t pad;
};
static_assert(sizeof(CompanyNavEdge) == 16, "CompanyNavEdge must be 16 bytes");

struct FerryNavEdge {
    void* target_nav_obj;
    uint16_t dist;
    uint16_t cost_idx;
    uint32_t pad0;
    uint16_t extra;
    uint16_t pad1;
    uint32_t pad2;
};
static_assert(sizeof(FerryNavEdge) == 24, "FerryNavEdge must be 24 bytes");

struct UidLookupCache {
    static constexpr uint64_t EMPTY = ~0ULL;
    struct Slot {
        uint64_t uid = EMPTY;
        void* nav_obj = nullptr;
        uint32_t ref_delta = 0;
        uint32_t valid_live = 0;
    };

    const void* tracked_data = nullptr;
    uint64_t tracked_size = 0;
    std::vector<Slot> slots;
    size_t mask = 0;

    static inline uint64_t mix64(uint64_t x) noexcept {
        x ^= x >> 30;
        x *= 0xbf58476d1ce4e5b9ULL;
        x ^= x >> 27;
        x *= 0x94d049bb133111ebULL;
        x ^= x >> 31;
        return x;
    }

    void flush_refcounts() noexcept {
        for (auto& s : slots) {
            if (s.ref_delta > 0 && s.nav_obj) {
                auto* ref = reinterpret_cast<volatile LONG*>(static_cast<uint8_t*>(s.nav_obj) + 8);
                InterlockedExchangeAdd(ref, static_cast<LONG>(s.ref_delta));
                s.ref_delta = 0;
            }
        }
    }

    void ensure(const PrismArray<void*>* sorted_items) {
        if (sorted_items->data == tracked_data && sorted_items->size == tracked_size && !slots.empty()) {
            return;
        }
        flush_refcounts();
        tracked_data = sorted_items->data;
        tracked_size = sorted_items->size;
        size_t cap = 1024;
        while (cap < sorted_items->size * 2) cap <<= 1;
        slots.assign(cap, Slot{});
        mask = cap - 1;
        for (uint64_t i = 0; i < sorted_items->size; ++i) {
            const auto* item = static_cast<const uint8_t*>(sorted_items->data[i]);
            uint64_t uid = *reinterpret_cast<const uint64_t*>(item + 0x40);
            void* nav_obj = *reinterpret_cast<void* const*>(item + 0x58);
            const uint32_t live = (nav_obj && *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(nav_obj) + 8) < 0) ? 1u : 0u;
            size_t p = static_cast<size_t>(mix64(uid)) & mask;
            while (slots[p].uid != EMPTY) p = (p + 1) & mask;
            slots[p] = Slot{uid, nav_obj, 0u, live};
        }
    }

    inline bool find(uint64_t uid, void*& out_nav_obj) const noexcept {
        size_t p = static_cast<size_t>(mix64(uid)) & mask;
        while (slots[p].uid != EMPTY) {
            if (slots[p].uid == uid) {
                out_nav_obj = slots[p].nav_obj;
                return true;
            }
            p = (p + 1) & mask;
        }
        return false;
    }

    inline bool find_and_retain(uint64_t uid, void*& out_nav_obj) noexcept {
        size_t p = static_cast<size_t>(mix64(uid)) & mask;
        while (slots[p].uid != EMPTY) {
            if (slots[p].uid == uid) {
                if (slots[p].valid_live) {
                    ++slots[p].ref_delta;
                    out_nav_obj = slots[p].nav_obj;
                } else {
                    out_nav_obj = nullptr;
                }
                return true;
            }
            p = (p + 1) & mask;
        }
        return false;
    }

    void reset() {
        flush_refcounts();
        tracked_data = nullptr;
        tracked_size = 0;
        slots.clear();
        mask = 0;
    }
};

thread_local UidLookupCache g_uid_cache;
thread_local std::vector<uint8_t> g_bulk_read_scratch;

static inline uint64_t get_nav_cost_count() noexcept {
    if (!g_exe_base) return ~0ULL;
    const uintptr_t world = *reinterpret_cast<const uintptr_t*>(g_exe_base + RVA_GLOBAL_WORLD_PTR);
    if (!world) return 0;
    return *reinterpret_cast<const uint64_t*>(world + 0xa10);
}

static inline void* retain_nav_obj(void* obj) noexcept {
    if (!obj) return nullptr;
    auto* ref = reinterpret_cast<volatile LONG*>(static_cast<uint8_t*>(obj) + 8);
    if (*ref >= 0) return nullptr;
    LONG after = InterlockedIncrement(ref);
    if (after < 0) return obj;
    InterlockedDecrement(ref);
    return nullptr;
}

uint64_t detour_company_nav_load(void* self, void* file, PrismArray<void*>* sorted_items) {
    if (!self || !file || !sorted_items || !g_file_read) {
        return g_hook_compnav.orig<fn_entity_nav_load_t>()(self, file, sorted_items);
    }

    uint32_t count = 0;
    if (!g_file_read(file, &count, 4)) return 0;

    auto* arr = reinterpret_cast<PrismArray<CompanyNavEdge>*>(static_cast<uint8_t*>(self) + 0x18);
    const uint64_t old_size = arr->size;
    const uint64_t needed = old_size + count;
    if (arr->capacity < needed) {
        if (!arr->vtable || !arr->vtable->reserve || !arr->vtable->reserve(arr, needed)) {
            return 0;
        }
    }
    if (count == 0) return 1;
    if (sorted_items->size == 0) return 0;

    const uint64_t bytes = static_cast<uint64_t>(count) * sizeof(DiskCompanyNavRec);
    if (g_bulk_read_scratch.size() < bytes) {
        g_bulk_read_scratch.resize(static_cast<size_t>(bytes));
    }
    if (!g_file_read(file, g_bulk_read_scratch.data(), bytes)) return 0;

    g_uid_cache.ensure(sorted_items);
    const uint64_t max_cost = get_nav_cost_count();
    const auto* recs = reinterpret_cast<const DiskCompanyNavRec*>(g_bulk_read_scratch.data());
    CompanyNavEdge* dst = arr->data + old_size;

    for (uint32_t i = 0; i < count; ++i) {
        const auto& r = recs[i];
        if (r.cost_idx != 0xFFFF && r.cost_idx >= max_cost) {
            arr->size = old_size + i;
            g_uid_cache.flush_refcounts();
            return 0;
        }
        void* retained_obj = nullptr;
        if (!g_uid_cache.find_and_retain(r.uid, retained_obj)) {
            arr->size = old_size + i;
            g_uid_cache.flush_refcounts();
            return 0;
        }
        dst[i].target_nav_obj = retained_obj;
        dst[i].dist = r.dist;
        dst[i].cost_idx = r.cost_idx;
        dst[i].pad = 0;
    }
    arr->size = needed;
    if (!g_in_navcache_load || !g_hook_navclear.installed) g_uid_cache.flush_refcounts();
    return 1;
}

uint64_t detour_ferry_nav_load(void* self, void* file, PrismArray<void*>* sorted_items) {
    if (!self || !file || !sorted_items || !g_file_read) {
        return g_hook_ferrynav.orig<fn_entity_nav_load_t>()(self, file, sorted_items);
    }

    uint32_t count = 0;
    if (!g_file_read(file, &count, 4)) return 0;

    auto* arr = reinterpret_cast<PrismArray<FerryNavEdge>*>(static_cast<uint8_t*>(self) + 0x18);
    const uint64_t old_size = arr->size;
    const uint64_t needed = old_size + count;
    if (arr->capacity < needed) {
        if (!arr->vtable || !arr->vtable->reserve || !arr->vtable->reserve(arr, needed)) {
            return 0;
        }
    }
    if (count == 0) return 1;
    if (sorted_items->size == 0) return 0;

    const uint64_t bytes = static_cast<uint64_t>(count) * sizeof(DiskFerryNavRec);
    if (g_bulk_read_scratch.size() < bytes) {
        g_bulk_read_scratch.resize(static_cast<size_t>(bytes));
    }
    if (!g_file_read(file, g_bulk_read_scratch.data(), bytes)) return 0;

    g_uid_cache.ensure(sorted_items);
    const uint64_t max_cost = get_nav_cost_count();
    const auto* recs = reinterpret_cast<const DiskFerryNavRec*>(g_bulk_read_scratch.data());
    FerryNavEdge* dst = arr->data + old_size;

    for (uint32_t i = 0; i < count; ++i) {
        const auto& r = recs[i];
        if (r.cost_idx != 0xFFFF && r.cost_idx >= max_cost) {
            arr->size = old_size + i;
            g_uid_cache.flush_refcounts();
            return 0;
        }
        void* retained_obj = nullptr;
        if (!g_uid_cache.find_and_retain(r.uid, retained_obj)) {
            arr->size = old_size + i;
            g_uid_cache.flush_refcounts();
            return 0;
        }
        dst[i].target_nav_obj = retained_obj;
        dst[i].dist = r.dist;
        dst[i].cost_idx = r.cost_idx;
        dst[i].pad0 = 0;
        dst[i].extra = r.extra;
        dst[i].pad1 = 0;
        dst[i].pad2 = 0;
    }
    arr->size = needed;
    if (!g_in_navcache_load || !g_hook_navclear.installed) g_uid_cache.flush_refcounts();
    return 1;
}

void detour_navcache_clear_entities(void* rcx, void* entities) {
    g_uid_cache.flush_refcounts();
    g_hook_navclear.orig<fn_navcache_clear_t>()(rcx, entities);
}

static inline void sha_update(void* sha, const void* data, uint64_t len) {
    using fn_t = void (*)(void*, const void*, uint64_t);
    auto vtbl = *reinterpret_cast<void***>(sha);
    reinterpret_cast<fn_t>(vtbl[2])(sha, data, len);
}

static inline void sha_finish(void* sha, uint8_t out[32]) {
    using fn_t = void (*)(void*, uint8_t*);
    auto vtbl = *reinterpret_cast<void***>(sha);
    reinterpret_cast<fn_t>(vtbl[4])(sha, out);
}

static inline void sha_destroy(void* sha) {
    using fn_t = void (*)(void*, int);
    auto vtbl = *reinterpret_cast<void***>(sha);
    reinterpret_cast<fn_t>(vtbl[0])(sha, 1);
}

static void hash_entity_topology(void* sha, const PrismArray<void*>* arr, uint32_t tag) {
    sha_update(sha, &tag, 4);
    if (!arr || !arr->data || arr->size == 0) {
        uint32_t zero = 0;
        sha_update(sha, &zero, 4);
        return;
    }

    struct ItemKey {
        uint64_t uid;
        uint32_t type;
        uint32_t pad;
    };
    static_assert(sizeof(ItemKey) == 16, "ItemKey must have no uninitialized padding");
    std::vector<ItemKey> keys;
    keys.reserve(static_cast<size_t>(arr->size));
    for (uint64_t i = 0; i < arr->size; ++i) {
        const auto* item = static_cast<const uint8_t*>(arr->data[i]);
        if (!item) continue;
        if (*reinterpret_cast<void* const*>(item + 0x58) == nullptr) continue;
        uint64_t uid = *reinterpret_cast<const uint64_t*>(item + 0x40);
        uint32_t type = static_cast<uint32_t>(item[0x0A]);
        keys.push_back(ItemKey{uid, type, 0});
    }
    std::sort(keys.begin(), keys.end(), [](const ItemKey& a, const ItemKey& b) {
        return a.uid < b.uid;
    });

    const uint32_t cnt = static_cast<uint32_t>(keys.size());
    sha_update(sha, &cnt, 4);
    if (!keys.empty()) {
        sha_update(sha, keys.data(), static_cast<uint64_t>(keys.size()) * sizeof(ItemKey));
    }
}

uint64_t detour_navcache_hash(void* map, uint8_t* out_sha256,
                              PrismArray<void*>* companies, PrismArray<void*>* ferries) {
    if (!map || !out_sha256 || !g_sha256_create || !g_hash_roadgraph || !g_hash_routedata) {
        return g_hook_navhash.orig<fn_navcache_hash_t>()(map, out_sha256, companies, ferries);
    }

    const double t0 = now_ms();
    void* road_graph = *reinterpret_cast<void**>(static_cast<uint8_t*>(map) + 0x860);

    uint8_t static_digest[32];
    bool cached_hit = false;
    {
        std::lock_guard<std::mutex> lock(g_static_hash_mutex);
        if (g_static_map_hash.valid &&
            g_static_map_hash.map_ptr == map &&
            g_static_map_hash.road_graph_ptr == road_graph) {
            std::memcpy(static_digest, g_static_map_hash.digest, 32);
            cached_hit = true;
        }
    }

    bool disk_hit = false;
    if (!cached_hit) {
        uint8_t modset_digest[32]{};
        const bool have_modset = compute_active_modset_digest(modset_digest);
        if (have_modset && load_static_map_hash_from_disk(modset_digest, static_digest)) {
            disk_hit = true;
        } else {
            void* sha1 = nullptr;
            g_sha256_create(&sha1);
            if (!sha1) {
                return g_hook_navhash.orig<fn_navcache_hash_t>()(map, out_sha256, companies, ferries);
            }
            const char* ver_str = *reinterpret_cast<const char* const*>(g_exe_base + RVA_VERSION_STR_PTR);
            if (ver_str) {
                sha_update(sha1, ver_str, std::strlen(ver_str) + 1);
            }
            g_hash_roadgraph(road_graph, sha1);
            g_hash_routedata(map, sha1);
            sha_finish(sha1, static_digest);
            sha_destroy(sha1);

            if (have_modset) {
                save_static_map_hash_to_disk(modset_digest, static_digest);
            }
        }

        std::lock_guard<std::mutex> lock(g_static_hash_mutex);
        g_static_map_hash.valid = true;
        g_static_map_hash.map_ptr = map;
        g_static_map_hash.road_graph_ptr = road_graph;
        std::memcpy(g_static_map_hash.digest, static_digest, 32);
    }

    void* sha2 = nullptr;
    g_sha256_create(&sha2);
    if (!sha2) {
        return g_hook_navhash.orig<fn_navcache_hash_t>()(map, out_sha256, companies, ferries);
    }
    static constexpr char kTag[] = "ETS2OPT_V5";
    sha_update(sha2, kTag, sizeof(kTag));
    sha_update(sha2, static_digest, 32);
    sha_finish(sha2, out_sha256);
    sha_destroy(sha2);

    log_msg(SCS_LOG_TYPE_message, "NavCacheHash (%s): %.2f ms [map_hash=%02x%02x%02x%02x%02x%02x%02x%02x]",
            cached_hit ? "static-map RAM HIT" : (disk_hit ? "static-map DISK HIT" : "computed static map"),
            now_ms() - t0,
            out_sha256[0], out_sha256[1], out_sha256[2], out_sha256[3],
            out_sha256[4], out_sha256[5], out_sha256[6], out_sha256[7]);
    return 1;
}

static bool try_load_delta_from_ram(void* map, PrismArray<void*>* companies, PrismArray<void*>* ferries) {
    if (!map || !companies || !ferries) return false;

    uint8_t cur_static[32];
    {
        std::lock_guard<std::mutex> hlock(g_static_hash_mutex);
        if (!g_static_map_hash.valid) return false;
        std::memcpy(cur_static, g_static_map_hash.digest, 32);
    }

    std::lock_guard<std::mutex> rlock(g_ram_mutex);
    const NavCacheRamSlot* best = nullptr;
    for (size_t i = 0; i < NAVCACHE_RAM_SLOTS; ++i) {
        const auto& s = g_ram_slots[i];
        if (!s.data.empty() && s.has_static_digest &&
            std::memcmp(s.static_digest, cur_static, 32) == 0) {
            if (!best || s.use_tick > best->use_tick) best = &s;
        }
    }
    if (!best || best->data.size() < 48) return false;

    const uint8_t* buf = best->data.data();
    const size_t len = best->data.size();
    uint32_t magic = 0, ver = 0;
    std::memcpy(&magic, buf, 4);
    std::memcpy(&ver, buf + 4, 4);
    if (magic != 0x4356414EU || ver != 3) return false;

    auto build_active_map = [](const PrismArray<void*>* src, UidLookupCache& cache) -> uint32_t {
        std::vector<void*> active;
        active.reserve(static_cast<size_t>(src->size));
        for (uint64_t i = 0; i < src->size; ++i) {
            auto* item = static_cast<uint8_t*>(src->data[i]);
            if (item && *reinterpret_cast<void**>(item + 0x58) != nullptr) {
                active.push_back(item);
            }
        }
        PrismArray<void*> fake{};
        fake.data = active.data();
        fake.size = active.size();
        fake.capacity = active.size();
        cache.reset();
        if (!active.empty()) cache.ensure(&fake);
        return static_cast<uint32_t>(active.size());
    };

    UidLookupCache comp_map, ferry_map;
    const uint32_t cur_comps = build_active_map(companies, comp_map);
    const uint32_t cur_ferries = build_active_map(ferries, ferry_map);
    if (cur_comps == 0) return false;

    size_t off = 40;
    if (off + 4 > len) return false;
    uint32_t cost_count = 0;
    std::memcpy(&cost_count, buf + off, 4);
    off += 4;
    const size_t cost_bytes = static_cast<size_t>(cost_count) * sizeof(NavCost);
    if (off + cost_bytes + 4 > len) return false;
    const size_t cost_off = off;
    off += cost_bytes;

    uint32_t file_comps = 0;
    std::memcpy(&file_comps, buf + off, 4);
    off += 4;
    const size_t comps_start = off;
    uint32_t matched_comps = 0;
    for (uint32_t i = 0; i < file_comps; ++i) {
        if (off + 16 > len) return false;
        uint64_t uid = 0;
        uint32_t edges = 0;
        std::memcpy(&uid, buf + off, 8);
        std::memcpy(&edges, buf + off + 12, 4);
        off += 16 + static_cast<size_t>(edges) * sizeof(DiskCompanyNavRec);
        if (off > len) return false;
        void* tmp = nullptr;
        if (comp_map.find(uid, tmp)) ++matched_comps;
    }

    if (off + 4 > len) return false;
    uint32_t file_ferries = 0;
    std::memcpy(&file_ferries, buf + off, 4);
    off += 4;
    const size_t ferries_start = off;
    uint32_t matched_ferries = 0;
    for (uint32_t i = 0; i < file_ferries; ++i) {
        if (off + 16 > len) return false;
        uint64_t uid = 0;
        uint32_t edges = 0;
        std::memcpy(&uid, buf + off, 8);
        std::memcpy(&edges, buf + off + 12, 4);
        off += 16 + static_cast<size_t>(edges) * sizeof(DiskFerryNavRec);
        if (off > len) return false;
        void* tmp = nullptr;
        if (ferry_map.find(uid, tmp)) ++matched_ferries;
    }

    if (matched_comps * 100 < cur_comps * 95) return false;
    if (cur_ferries > 0 && matched_ferries * 100 < cur_ferries * 95) return false;

    auto clear_comp_edges = [](void* self_nav) {
        auto* arr = reinterpret_cast<PrismArray<CompanyNavEdge>*>(static_cast<uint8_t*>(self_nav) + 0x18);
        if (arr->data && arr->size > 0) {
            for (uint64_t j = 0; j < arr->size; ++j) {
                void* obj = arr->data[j].target_nav_obj;
                if (obj) {
                    auto* rc = reinterpret_cast<volatile LONG*>(static_cast<uint8_t*>(obj) + 0x08);
                    InterlockedDecrement(rc);
                }
            }
            arr->size = 0;
        }
    };
    auto clear_ferry_edges = [](void* self_nav) {
        auto* arr = reinterpret_cast<PrismArray<FerryNavEdge>*>(static_cast<uint8_t*>(self_nav) + 0x18);
        if (arr->data && arr->size > 0) {
            for (uint64_t j = 0; j < arr->size; ++j) {
                void* obj = arr->data[j].target_nav_obj;
                if (obj) {
                    auto* rc = reinterpret_cast<volatile LONG*>(static_cast<uint8_t*>(obj) + 0x08);
                    InterlockedDecrement(rc);
                }
            }
            arr->size = 0;
        }
    };

    for (uint64_t i = 0; i < companies->size; ++i) {
        auto* item = static_cast<uint8_t*>(companies->data[i]);
        if (item) {
            void* nav = *reinterpret_cast<void**>(item + 0x58);
            if (nav) clear_comp_edges(nav);
        }
    }
    for (uint64_t i = 0; i < ferries->size; ++i) {
        auto* item = static_cast<uint8_t*>(ferries->data[i]);
        if (item) {
            void* nav = *reinterpret_cast<void**>(item + 0x58);
            if (nav) clear_ferry_edges(nav);
        }
    }

    auto* cost_arr = reinterpret_cast<PrismArray<NavCost>*>(static_cast<uint8_t*>(map) + 0xa00);
    cost_arr->size = 0;
    if (cost_count > 0) {
        if (cost_arr->capacity < cost_count) {
            if (!cost_arr->vtable || !cost_arr->vtable->reserve ||
                !cost_arr->vtable->reserve(cost_arr, cost_count)) {
                return false;
            }
        }
        std::memcpy(cost_arr->data, buf + cost_off, cost_bytes);
        cost_arr->size = cost_count;
    }

    off = comps_start;
    for (uint32_t i = 0; i < file_comps; ++i) {
        uint64_t uid = 0;
        uint32_t edges = 0;
        std::memcpy(&uid, buf + off, 8);
        std::memcpy(&edges, buf + off + 12, 4);
        off += 16;
        const auto* recs = reinterpret_cast<const DiskCompanyNavRec*>(buf + off);
        off += static_cast<size_t>(edges) * sizeof(DiskCompanyNavRec);

        void* self_nav = nullptr;
        if (!comp_map.find(uid, self_nav) || !self_nav) continue;

        auto* arr = reinterpret_cast<PrismArray<CompanyNavEdge>*>(static_cast<uint8_t*>(self_nav) + 0x18);
        const uint64_t old_size = arr->size;
        const uint64_t needed = old_size + edges;
        if (arr->capacity < needed) {
            if (!arr->vtable || !arr->vtable->reserve || !arr->vtable->reserve(arr, needed)) {
                return false;
            }
        }
        CompanyNavEdge* dst = arr->data + old_size;
        uint32_t written = 0;
        for (uint32_t e = 0; e < edges; ++e) {
            void* target_nav = nullptr;
            if (!comp_map.find(recs[e].uid, target_nav)) continue;
            if (recs[e].cost_idx != 0xFFFF && recs[e].cost_idx >= cost_count) continue;
            dst[written].target_nav_obj = retain_nav_obj(target_nav);
            dst[written].dist = recs[e].dist;
            dst[written].cost_idx = recs[e].cost_idx;
            dst[written].pad = 0;
            ++written;
        }
        arr->size = old_size + written;
    }

    off = ferries_start;
    for (uint32_t i = 0; i < file_ferries; ++i) {
        uint64_t uid = 0;
        uint32_t edges = 0;
        std::memcpy(&uid, buf + off, 8);
        std::memcpy(&edges, buf + off + 12, 4);
        off += 16;
        const auto* recs = reinterpret_cast<const DiskFerryNavRec*>(buf + off);
        off += static_cast<size_t>(edges) * sizeof(DiskFerryNavRec);

        void* self_nav = nullptr;
        if (!ferry_map.find(uid, self_nav) || !self_nav) continue;

        auto* arr = reinterpret_cast<PrismArray<FerryNavEdge>*>(static_cast<uint8_t*>(self_nav) + 0x18);
        const uint64_t old_size = arr->size;
        const uint64_t needed = old_size + edges;
        if (arr->capacity < needed) {
            if (!arr->vtable || !arr->vtable->reserve || !arr->vtable->reserve(arr, needed)) {
                return false;
            }
        }
        FerryNavEdge* dst = arr->data + old_size;
        uint32_t written = 0;
        for (uint32_t e = 0; e < edges; ++e) {
            void* target_nav = nullptr;
            if (!ferry_map.find(recs[e].uid, target_nav)) continue;
            if (recs[e].cost_idx != 0xFFFF && recs[e].cost_idx >= cost_count) continue;
            dst[written].target_nav_obj = retain_nav_obj(target_nav);
            dst[written].dist = recs[e].dist;
            dst[written].cost_idx = recs[e].cost_idx;
            dst[written].pad0 = 0;
            dst[written].extra = recs[e].extra;
            dst[written].pad1 = 0;
            dst[written].pad2 = 0;
            ++written;
        }
        arr->size = old_size + written;
    }

    log_msg(SCS_LOG_TYPE_message,
            "NavCacheDeltaFallback: HIT from same-static-map RAM cache (comps=%u/%u, ferries=%u/%u)",
            matched_comps, cur_comps, matched_ferries, cur_ferries);
    return true;
}

uint64_t detour_navcache_load(void* map, void* companies, void* ferries) {
    const double t0 = now_ms();
    g_uid_cache.reset();
    g_in_navcache_load = true;
    uint64_t ok = g_hook_navload.orig<fn_navcache_load_t>()(map, companies, ferries);
    g_in_navcache_load = false;
    g_uid_cache.reset();

    if ((ok & 0xFF) == 0) {
        if (try_load_delta_from_ram(map,
                                    static_cast<PrismArray<void*>*>(companies),
                                    static_cast<PrismArray<void*>*>(ferries))) {
            log_msg(SCS_LOG_TYPE_message, "NavCacheLoad: DELTA-HIT in %.1f ms", now_ms() - t0);
            return 1;
        }
    }

    log_msg(SCS_LOG_TYPE_message, "NavCacheLoad: %s in %.1f ms",
            (ok & 0xFF) ? "HIT" : "MISS", now_ms() - t0);
    flush_and_log_sii_stats("NavCacheLoad");
    return ok;
}

void detour_navcache_generate(void* map, void* companies, void* ferries, uint8_t flag) {
    {
        std::lock_guard<std::mutex> lock(g_intern_mutex);
        g_intern_cache.reset();
        g_intern_cache.hits.store(0, std::memory_order_relaxed);
        g_intern_cache.misses.store(0, std::memory_order_relaxed);
    }
    clear_road_csr_cache();
    const double t0 = now_ms();
    g_in_navcache_generate.store(true, std::memory_order_release);
    g_navgen_dijkstra_us.store(0, std::memory_order_relaxed);
    g_navgen_task_count.store(0, std::memory_order_relaxed);
    g_hook_navgen.orig<fn_navcache_gen_t>()(map, companies, ferries, flag);
    g_in_navcache_generate.store(false, std::memory_order_release);
    clear_road_csr_cache();
    const double dt = now_ms() - t0;
    const double dijk_cpu_ms = static_cast<double>(g_navgen_dijkstra_us.load(std::memory_order_relaxed)) * 0.001;
    const uint32_t tasks_done = g_navgen_task_count.load(std::memory_order_relaxed);
    log_msg(SCS_LOG_TYPE_message,
            "NavCacheGenerate: %.1f ms (dijkstra_cpu=%.1f ms, tasks=%u, intern hits=%llu, unique=%llu)",
            dt, dijk_cpu_ms, tasks_done,
            static_cast<unsigned long long>(g_intern_cache.hits.load()),
            static_cast<unsigned long long>(g_intern_cache.misses.load()));
    flush_and_log_sii_stats("NavCacheGenerate");
}

}
