#pragma once
#include "common.hpp"
#include "convoy_mp.hpp"

namespace ets2opt {
struct FlatZipHdrTable {
    static constexpr uint64_t EMPTY = ~0ULL;
    struct Slot {
        uint64_t off  = EMPTY;
        uint32_t lens = 0;
    };
    std::vector<Slot> slots;
    size_t mask  = 0;
    size_t count = 0;

    static inline size_t hash_off(uint64_t x) noexcept {
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
        x ^= (x >> 27);
        return static_cast<size_t>(x);
    }

    void init_capacity(size_t expected) {
        size_t cap = 64;
        const size_t min_cap = expected * 2 + 16;
        while (cap < min_cap) cap <<= 1;
        slots.assign(cap, Slot{});
        mask = cap - 1;
        count = 0;
    }

    inline void insert(uint64_t off, uint32_t lens) noexcept {
        size_t idx = hash_off(off) & mask;
        while (slots[idx].off != EMPTY && slots[idx].off != off) {
            idx = (idx + 1) & mask;
        }
        if (slots[idx].off == EMPTY) ++count;
        slots[idx].off  = off;
        slots[idx].lens = lens;
    }

    inline bool find(uint64_t off, uint32_t& out_lens) const noexcept {
        if (slots.empty()) return false;
        size_t idx = hash_off(off) & mask;
        for (;;) {
            const Slot& s = slots[idx];
            if (s.off == EMPTY) return false;
            if (s.off == off) {
                out_lens = s.lens;
                return true;
            }
            idx = (idx + 1) & mask;
        }
    }
};

struct ZipHdrDiskEntry {
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    std::shared_ptr<const FlatZipHdrTable> local_hdr_tbl;
};

char g_zip_hdr_cache_path[MAX_PATH]{};
std::unordered_map<std::string, ZipHdrDiskEntry> g_zip_hdr_cache;
std::mutex g_zip_hdr_mutex;

static void load_zip_hdr_cache() {
    if (!g_zip_hdr_cache_path[0]) return;
    FILE* f = std::fopen(g_zip_hdr_cache_path, "rb");
    if (!f) return;

    char magic[8]{};
    uint32_t file_count = 0;
    if (std::fread(magic, 1, 8, f) != 8 || std::memcmp(magic, "ETS2ZHC1", 8) != 0 ||
        std::fread(&file_count, 4, 1, f) != 1 || file_count > 10000) {
        std::fclose(f);
        return;
    }

    std::lock_guard<std::mutex> lock(g_zip_hdr_mutex);
    g_zip_hdr_cache.clear();
    uint64_t total_entries = 0;
    for (uint32_t i = 0; i < file_count; ++i) {
        uint64_t fsize = 0, mtime = 0;
        uint32_t plen = 0, nentries = 0;
        if (std::fread(&fsize, 8, 1, f) != 1 ||
            std::fread(&mtime, 8, 1, f) != 1 ||
            std::fread(&plen, 4, 1, f) != 1 || plen == 0 || plen > 4096 ||
            std::fread(&nentries, 4, 1, f) != 1 || nentries > 2000000) {
            break;
        }
        std::string path(plen, '\0');
        if (std::fread(path.data(), 1, plen, f) != plen) break;

        struct PackedRec { uint64_t off; uint32_t lens; };
        std::vector<PackedRec> recs(nentries);
        if (nentries > 0 && std::fread(recs.data(), sizeof(PackedRec), nentries, f) != nentries) break;

        auto tbl = std::make_shared<FlatZipHdrTable>();
        if (nentries > 0) {
            tbl->init_capacity(nentries);
            for (const auto& r : recs) {
                tbl->insert(r.off, r.lens);
            }
        }
        ZipHdrDiskEntry e{};
        e.file_size = fsize;
        e.mtime = mtime;
        e.local_hdr_tbl = std::move(tbl);
        total_entries += nentries;
        g_zip_hdr_cache[std::move(path)] = std::move(e);
    }
    std::fclose(f);
    log_msg(SCS_LOG_TYPE_message, "ZipHdrCache: loaded %zu cached ZIP archives (%llu local headers) from disk",
            g_zip_hdr_cache.size(), static_cast<unsigned long long>(total_entries));
}

static void save_zip_hdr_cache() {
    if (!g_zip_hdr_cache_path[0]) return;
    std::lock_guard<std::mutex> lock(g_zip_hdr_mutex);
    std::string tmp_path = std::string(g_zip_hdr_cache_path) + ".tmp";
    FILE* f = std::fopen(tmp_path.c_str(), "wb");
    if (!f) return;

    std::fwrite("ETS2ZHC1", 1, 8, f);
    const uint32_t file_count = static_cast<uint32_t>(g_zip_hdr_cache.size());
    std::fwrite(&file_count, 4, 1, f);
    struct PackedRec { uint64_t off; uint32_t lens; };
    std::vector<PackedRec> recs;
    for (const auto& kv : g_zip_hdr_cache) {
        const uint32_t plen = static_cast<uint32_t>(kv.first.size());
        const auto* tbl = kv.second.local_hdr_tbl.get();
        const uint32_t nentries = tbl ? static_cast<uint32_t>(tbl->count) : 0u;
        std::fwrite(&kv.second.file_size, 8, 1, f);
        std::fwrite(&kv.second.mtime, 8, 1, f);
        std::fwrite(&plen, 4, 1, f);
        std::fwrite(&nentries, 4, 1, f);
        std::fwrite(kv.first.data(), 1, plen, f);
        recs.clear();
        if (tbl && nentries > 0) {
            recs.reserve(nentries);
            for (const auto& s : tbl->slots) {
                if (s.off != FlatZipHdrTable::EMPTY) {
                    recs.push_back(PackedRec{s.off, s.lens});
                }
            }
            std::fwrite(recs.data(), sizeof(PackedRec), recs.size(), f);
        }
    }
    std::fclose(f);
    MoveFileExA(tmp_path.c_str(), g_zip_hdr_cache_path, MOVEFILE_REPLACE_EXISTING);
}

struct ZipFastProxyFile {
    void**   vtable;
    uint64_t pad08;
    uint8_t  orig_10_28[0x18];
    uint64_t cursor;
    void*    orig_file;
    uint64_t file_size;
    const uint8_t* tail_buf;
    uint64_t tail_off;
    size_t   tail_len;
    const uint8_t* cd_buf;
    uint64_t cd_off;
    size_t   cd_len;
    const FlatZipHdrTable* local_hdr_tbl;
};

static uint8_t zip_proxy_stat(void* self_ptr, void* out_stat) {
    auto* p = static_cast<ZipFastProxyFile*>(self_ptr);
    if (!p || !out_stat) return 0;
    *reinterpret_cast<uint64_t*>(static_cast<uint8_t*>(out_stat) + 0x10) = p->file_size;
    return 1;
}

static uint8_t zip_proxy_is_buffered(void*) {
    return 0;
}

static void* zip_proxy_pread(void* self_ptr, void* dst, uint64_t len, uint64_t off, uint32_t flags) {
    auto* p = static_cast<ZipFastProxyFile*>(self_ptr);
    if (!p || !dst) return nullptr;

    if (len == 0x1e && p->local_hdr_tbl) {
        uint32_t packed = 0;
        if (p->local_hdr_tbl->find(off, packed)) {
            auto* d = static_cast<uint8_t*>(dst);
            std::memset(d, 0, 0x1e);
            const uint16_t name_len  = static_cast<uint16_t>(packed & 0xffffu);
            const uint16_t extra_len = static_cast<uint16_t>(packed >> 16);
            std::memcpy(d + 26, &name_len, 2);
            std::memcpy(d + 28, &extra_len, 2);
            return reinterpret_cast<void*>(1);
        }
    }

    if (p->cd_buf && off >= p->cd_off && (off - p->cd_off) + len <= p->cd_len) {
        std::memcpy(dst, p->cd_buf + (off - p->cd_off), static_cast<size_t>(len));
        return reinterpret_cast<void*>(1);
    }

    if (p->tail_buf && off >= p->tail_off && (off - p->tail_off) + len <= p->tail_len) {
        std::memcpy(dst, p->tail_buf + (off - p->tail_off), static_cast<size_t>(len));
        return reinterpret_cast<void*>(1);
    }

    if (p->orig_file) {
        void** ovtbl = *reinterpret_cast<void***>(p->orig_file);
        using fn_pread_t = void* (*)(void*, void*, uint64_t, uint64_t, uint32_t);
        using fn_wait_t  = uint8_t (*)(void*, void*);
        void* h = reinterpret_cast<fn_pread_t>(ovtbl[0x18 / 8])(p->orig_file, dst, len, off, flags);
        if (h && reinterpret_cast<fn_wait_t>(ovtbl[0x38 / 8])(p->orig_file, h)) {
            return reinterpret_cast<void*>(1);
        }
    }
    return nullptr;
}

static uint8_t zip_proxy_wait(void*, void* handle) {
    return handle != nullptr ? 1 : 0;
}

static void* g_zip_proxy_vtbl[12] = {
    nullptr,
    reinterpret_cast<void*>(&zip_proxy_stat),
    reinterpret_cast<void*>(&zip_proxy_is_buffered),
    reinterpret_cast<void*>(&zip_proxy_pread),
    nullptr,
    nullptr,
    nullptr,
    reinterpret_cast<void*>(&zip_proxy_wait),
    nullptr, nullptr, nullptr, nullptr
};

static bool win32_pread_exact(HANDLE hf, uint64_t off, void* dst, DWORD len) {
    OVERLAPPED ov{};
    ov.Offset     = static_cast<DWORD>(off & 0xffffffffu);
    ov.OffsetHigh = static_cast<DWORD>(off >> 32);
    DWORD got = 0;
    return ReadFile(hf, dst, len, &got, &ov) && got == len;
}

uint64_t detour_zipfs_init(void* zipfs_ptr, uint32_t max_depth) {
    mark_def_text_recheck();
    if (!zipfs_ptr || !g_exe_base) {
        return g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    }

    auto* z = static_cast<uint8_t*>(zipfs_ptr);
    void* orig_file = *reinterpret_cast<void**>(z + 0x70);
    const char* zip_path = *reinterpret_cast<const char**>(z + 0x10);
    if (!orig_file || !zip_path || !zip_path[0]) {
        return g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    }

    std::wstring wpath;
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!utf8_to_wide(zip_path, wpath) ||
        !GetFileAttributesExW(wpath.c_str(), GetFileExInfoStandard, &fad)) {
        return g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    }

    const uint64_t fsize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
    const uint64_t mtime = (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                           fad.ftLastWriteTime.dwLowDateTime;
    if (fsize < 65536) {
        return g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    }

    const double t0 = now_ms();
    HANDLE hf = CreateFileW(wpath.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        return g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    }

    const uint64_t tail_len64 = std::min<uint64_t>(fsize, 65557);
    const uint64_t tail_off   = fsize - tail_len64;
    std::vector<uint8_t> tail_buf(static_cast<size_t>(tail_len64));
    if (!win32_pread_exact(hf, tail_off, tail_buf.data(), static_cast<DWORD>(tail_len64))) {
        CloseHandle(hf);
        return g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    }

    int64_t eocd_pos = -1;
    for (int64_t i = static_cast<int64_t>(tail_buf.size()) - 22; i >= 0; --i) {
        uint32_t sig = 0;
        std::memcpy(&sig, tail_buf.data() + i, 4);
        if (sig == 0x06054b50u) {
            eocd_pos = i;
            break;
        }
    }
    if (eocd_pos < 0) {
        CloseHandle(hf);
        return g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    }

    uint16_t cd_entries16 = 0;
    uint32_t cd_size32 = 0, cd_off32 = 0;
    std::memcpy(&cd_entries16, tail_buf.data() + eocd_pos + 10, 2);
    std::memcpy(&cd_size32,    tail_buf.data() + eocd_pos + 12, 4);
    std::memcpy(&cd_off32,     tail_buf.data() + eocd_pos + 16, 4);

    uint64_t cd_entries = cd_entries16;
    uint64_t cd_size    = cd_size32;
    uint64_t cd_off     = cd_off32;

    const uint64_t eocd_file_off = tail_off + static_cast<uint64_t>(eocd_pos);
    if (eocd_file_off >= 20) {
        uint8_t loc[20]{};
        if (win32_pread_exact(hf, eocd_file_off - 20, loc, 20)) {
            uint32_t loc_sig = 0;
            std::memcpy(&loc_sig, loc, 4);
            if (loc_sig == 0x07064b50u) {
                uint64_t z64_off = 0;
                std::memcpy(&z64_off, loc + 8, 8);
                uint8_t z64[56]{};
                if (z64_off + 56 <= fsize && win32_pread_exact(hf, z64_off, z64, 56)) {
                    uint32_t z64_sig = 0;
                    std::memcpy(&z64_sig, z64, 4);
                    if (z64_sig == 0x06064b50u) {
                        std::memcpy(&cd_entries, z64 + 32, 8);
                        std::memcpy(&cd_size,    z64 + 40, 8);
                        std::memcpy(&cd_off,     z64 + 48, 8);
                    }
                }
            }
        }
    }

    if (cd_size == 0 || cd_size > 256ULL * 1024 * 1024 || cd_off + cd_size > fsize) {
        CloseHandle(hf);
        return g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    }

    std::vector<uint8_t> cd_buf(static_cast<size_t>(cd_size));
    if (!win32_pread_exact(hf, cd_off, cd_buf.data(), static_cast<DWORD>(cd_size))) {
        CloseHandle(hf);
        return g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    }
    CloseHandle(hf);

    std::shared_ptr<const FlatZipHdrTable> local_tbl;
    bool cache_hit = false;
    {
        std::lock_guard<std::mutex> lock(g_zip_hdr_mutex);
        auto it = g_zip_hdr_cache.find(zip_path);
        if (it != g_zip_hdr_cache.end() &&
            it->second.file_size == fsize &&
            it->second.mtime == mtime &&
            it->second.local_hdr_tbl) {
            local_tbl = it->second.local_hdr_tbl;
            cache_hit = true;
        }
    }

    if (!cache_hit && cd_entries >= 200) {
        std::vector<uint64_t> offsets;
        offsets.reserve(static_cast<size_t>(cd_entries));
        size_t pos = 0;
        for (uint64_t i = 0; i < cd_entries && pos + 46 <= cd_buf.size(); ++i) {
            uint32_t sig = 0;
            std::memcpy(&sig, cd_buf.data() + pos, 4);
            if (sig != 0x02014b50u) break;

            uint32_t comp32 = 0, uncomp32 = 0, lhoff32 = 0;
            uint16_t nlen = 0, elen = 0, clen = 0;
            std::memcpy(&comp32,   cd_buf.data() + pos + 20, 4);
            std::memcpy(&uncomp32, cd_buf.data() + pos + 24, 4);
            std::memcpy(&nlen,     cd_buf.data() + pos + 28, 2);
            std::memcpy(&elen,     cd_buf.data() + pos + 30, 2);
            std::memcpy(&clen,     cd_buf.data() + pos + 32, 2);
            std::memcpy(&lhoff32,  cd_buf.data() + pos + 42, 4);

            if (pos + 46 + nlen + elen + clen > cd_buf.size()) break;
            const bool is_dir_name = (nlen > 0 && cd_buf[pos + 46 + nlen - 1] == '/');

            uint64_t lhoff = lhoff32;
            if (lhoff32 == 0xffffffffu && elen > 0) {
                size_t ep = pos + 46 + nlen;
                const size_t eend = ep + elen;
                while (ep + 4 <= eend) {
                    uint16_t tag = 0, sz = 0;
                    std::memcpy(&tag, cd_buf.data() + ep, 2);
                    std::memcpy(&sz,  cd_buf.data() + ep + 2, 2);
                    ep += 4;
                    if (ep + sz > eend) break;
                    if (tag == 0x0001u) {
                        size_t zp = ep;
                        if (uncomp32 == 0xffffffffu && zp + 8 <= ep + sz) zp += 8;
                        if (comp32   == 0xffffffffu && zp + 8 <= ep + sz) zp += 8;
                        if (zp + 8 <= ep + sz) std::memcpy(&lhoff, cd_buf.data() + zp, 8);
                        break;
                    }
                    ep += sz;
                }
            }

            if (!is_dir_name && lhoff + 30 <= fsize) {
                offsets.push_back(lhoff);
            }
            pos += 46 + nlen + elen + clen;
        }

        if (!offsets.empty()) {
            std::vector<uint32_t> results(offsets.size(), 0xffffffffu);
            unsigned hw = std::thread::hardware_concurrency();
            if (hw < 2) hw = 2;
            if (hw > 8) hw = 8;
            const uint32_t nthreads = static_cast<uint32_t>(std::min<size_t>(offsets.size(), hw));
            const size_t chunk = (offsets.size() + nthreads - 1) / nthreads;

            std::vector<std::thread> workers;
            workers.reserve(nthreads);
            for (uint32_t t = 0; t < nthreads; ++t) {
                const size_t lo = t * chunk;
                const size_t hi = std::min(offsets.size(), lo + chunk);
                if (lo >= hi) break;
                workers.emplace_back([&, lo, hi]() {
                    HANDLE th = CreateFileW(wpath.c_str(), GENERIC_READ,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (th == INVALID_HANDLE_VALUE) return;
                    for (size_t k = lo; k < hi; ++k) {
                        uint32_t packed = 0;
                        if (win32_pread_exact(th, offsets[k] + 26, &packed, 4)) {
                            results[k] = packed;
                        }
                    }
                    CloseHandle(th);
                });
            }
            for (auto& w : workers) w.join();

            auto built = std::make_shared<FlatZipHdrTable>();
            built->init_capacity(offsets.size());
            for (size_t k = 0; k < offsets.size(); ++k) {
                if (results[k] != 0xffffffffu) {
                    built->insert(offsets[k], results[k]);
                }
            }
            if (built->count > 0) {
                local_tbl = built;
                {
                    std::lock_guard<std::mutex> lock(g_zip_hdr_mutex);
                    g_zip_hdr_cache[zip_path] = ZipHdrDiskEntry{fsize, mtime, local_tbl};
                }
                save_zip_hdr_cache();
            }
        }
    }

    ZipFastProxyFile proxy{};
    proxy.vtable        = g_zip_proxy_vtbl;
    std::memcpy(proxy.orig_10_28, static_cast<uint8_t*>(orig_file) + 0x10, 0x18);
    proxy.cursor        = 0;
    proxy.orig_file     = orig_file;
    proxy.file_size     = fsize;
    proxy.tail_buf      = tail_buf.data();
    proxy.tail_off      = tail_off;
    proxy.tail_len      = tail_buf.size();
    proxy.cd_buf        = cd_buf.data();
    proxy.cd_off        = cd_off;
    proxy.cd_len        = cd_buf.size();
    proxy.local_hdr_tbl = (local_tbl && local_tbl->count > 0) ? local_tbl.get() : nullptr;

    *reinterpret_cast<void**>(z + 0x70) = &proxy;
    const uint64_t ret = g_hook_zipfs_init.orig<fn_zipfs_init_t>()(zipfs_ptr, max_depth);
    *reinterpret_cast<void**>(z + 0x70) = orig_file;

    if (cd_entries >= 1000) {
        const char* base_name = std::strrchr(zip_path, '/');
        const char* base_name2 = std::strrchr(zip_path, '\\');
        if (base_name2 > base_name) base_name = base_name2;
        log_msg(SCS_LOG_TYPE_message,
                "ZipfsBulkMount: %s (%llu entries) in %.1f ms (%s)",
                base_name ? (base_name + 1) : zip_path,
                static_cast<unsigned long long>(cd_entries),
                now_ms() - t0,
                cache_hit ? "DISK CACHE HIT" : "8-THREAD COLD + CACHED");
    }
    return ret;
}

static fn_garage_qt_ctor_t   g_garage_qt_ctor   = nullptr;
static fn_garage_set_qt_t    g_garage_set_qt    = nullptr;
static fn_garage_quadtrees_t g_garage_quadtrees = nullptr;
static fn_unit_release_t     g_unit_release     = nullptr;
static fn_prefab_stat_read_t g_prefab_stat_read = nullptr;
static fn_prefab_list_push_t g_prefab_list_push = nullptr;

static inline bool item_uid_less(void* a, void* b) noexcept {
    return *reinterpret_cast<const uint64_t*>(reinterpret_cast<uintptr_t>(a) + 0x40) <
           *reinterpret_cast<const uint64_t*>(reinterpret_cast<uintptr_t>(b) + 0x40);
}

static inline bool node_uid_less(void* a, void* b) noexcept {
    return *reinterpret_cast<const uint64_t*>(reinterpret_cast<uintptr_t>(a) + 0x30) <
           *reinterpret_cast<const uint64_t*>(reinterpret_cast<uintptr_t>(b) + 0x30);
}

template <typename LessFn>
static void filter_append_merge_sorted(PrismArray<void*>* dst,
                                       void* const* base_data, uint64_t base_cnt,
                                       void* const* rem_data, uint64_t rem_cnt,
                                       void* const* add_data, uint64_t add_cnt,
                                       LessFn less_fn) {
    const uint64_t max_out = base_cnt + add_cnt;
    if (dst->capacity < max_out) {
        if (!dst->vtable->reserve(dst, max_out)) return;
    }

    uint64_t out_n = 0;
    if (rem_cnt == 0) {
        if (base_cnt > 0) {
            std::memcpy(dst->data, base_data, static_cast<size_t>(base_cnt) * sizeof(void*));
            out_n = base_cnt;
        }
    } else if (rem_cnt <= 8) {
        for (uint64_t i = 0; i < base_cnt; ++i) {
            void* p = base_data[i];
            bool skip = false;
            for (uint64_t r = 0; r < rem_cnt; ++r) {
                if (rem_data[r] == p) { skip = true; break; }
            }
            if (!skip) dst->data[out_n++] = p;
        }
    } else {
        size_t cap = 16;
        while (cap < static_cast<size_t>(rem_cnt) * 2 + 4) cap <<= 1;
        std::vector<uintptr_t> rset(cap, 0);
        const size_t mask = cap - 1;
        for (uint64_t r = 0; r < rem_cnt; ++r) {
            uintptr_t k = reinterpret_cast<uintptr_t>(rem_data[r]);
            if (!k) continue;
            size_t idx = static_cast<size_t>((k >> 4) ^ (k >> 13) ^ (k * 11400714819323198485ULL >> 48)) & mask;
            while (rset[idx] != 0 && rset[idx] != k) idx = (idx + 1) & mask;
            rset[idx] = k;
        }
        for (uint64_t i = 0; i < base_cnt; ++i) {
            void* p = base_data[i];
            const uintptr_t k = reinterpret_cast<uintptr_t>(p);
            size_t idx = static_cast<size_t>((k >> 4) ^ (k >> 13) ^ (k * 11400714819323198485ULL >> 48)) & mask;
            bool skip = false;
            while (rset[idx] != 0) {
                if (rset[idx] == k) { skip = true; break; }
                idx = (idx + 1) & mask;
            }
            if (!skip) dst->data[out_n++] = p;
        }
    }

    const uint64_t base_kept = out_n;
    if (add_cnt > 0) {
        std::memcpy(dst->data + out_n, add_data, static_cast<size_t>(add_cnt) * sizeof(void*));
        out_n += add_cnt;
    }
    dst->size = out_n;

    if (out_n > 1) {
        const bool base_sorted = std::is_sorted(dst->data, dst->data + base_kept, less_fn);
        if (base_sorted) {
            if (add_cnt > 0) {
                std::sort(dst->data + base_kept, dst->data + out_n, less_fn);
                if (base_kept > 0 && less_fn(dst->data[base_kept], dst->data[base_kept - 1])) {
                    std::inplace_merge(dst->data, dst->data + base_kept, dst->data + out_n, less_fn);
                }
            }
        } else {
            std::sort(dst->data, dst->data + out_n, less_fn);
        }
    }
}

void detour_garage_finish(uintptr_t param_1) {
    if (!param_1 || !g_exe_base || !g_op_new || !g_garage_qt_ctor || !g_garage_set_qt || !g_garage_quadtrees) {
        g_hook_garage_finish.orig<fn_garage_finish_t>()(param_1);
        return;
    }
    const double t0 = now_ms();
    const uintptr_t world = *reinterpret_cast<const uintptr_t*>(g_exe_base + RVA_GLOBAL_WORLD_PTR);
    if (!world) {
        g_hook_garage_finish.orig<fn_garage_finish_t>()(param_1);
        return;
    }

    HANDLE ev = *reinterpret_cast<HANDLE const*>(world + 0x3248);
    WaitForSingleObject(ev, INFINITE);

    auto* dst_items = reinterpret_cast<PrismArray<void*>*>(param_1 + 0x298);
    auto* dst_nodes = reinterpret_cast<PrismArray<void*>*>(param_1 + 0x2c0);

    void* const* w_items = *reinterpret_cast<void* const* const*>(world + 0x18);
    const uint64_t w_item_cnt = *reinterpret_cast<const uint64_t*>(world + 0x20);
    void* const* rem_items = *reinterpret_cast<void* const* const*>(param_1 + 0x200);
    const uint64_t rem_item_cnt = *reinterpret_cast<const uint64_t*>(param_1 + 0x208);
    void* const* add_items = *reinterpret_cast<void* const* const*>(param_1 + 0x250);
    const uint64_t add_item_cnt = *reinterpret_cast<const uint64_t*>(param_1 + 0x258);

    filter_append_merge_sorted(dst_items, w_items, w_item_cnt, rem_items, rem_item_cnt, add_items, add_item_cnt, item_uid_less);
    const double t1 = now_ms();

    void* const* w_nodes = *reinterpret_cast<void* const* const*>(world + 0x40);
    const uint64_t w_node_cnt = *reinterpret_cast<const uint64_t*>(world + 0x48);
    void* const* rem_nodes = *reinterpret_cast<void* const* const*>(param_1 + 0x228);
    const uint64_t rem_node_cnt = *reinterpret_cast<const uint64_t*>(param_1 + 0x230);
    void* const* add_nodes = *reinterpret_cast<void* const* const*>(param_1 + 0x278);
    const uint64_t add_node_cnt = *reinterpret_cast<const uint64_t*>(param_1 + 0x280);

    filter_append_merge_sorted(dst_nodes, w_nodes, w_node_cnt, rem_nodes, rem_node_cnt, add_nodes, add_node_cnt, node_uid_less);
    const double t2 = now_ms();

    void* qt0 = g_garage_qt_ctor(g_op_new(0x38));
    g_garage_set_qt(reinterpret_cast<void*>(param_1 + 0x2e8), qt0);
    void* qt1 = g_garage_qt_ctor(g_op_new(0x38));
    g_garage_set_qt(reinterpret_cast<void*>(param_1 + 0x2f0), qt1);
    void* qt2 = g_garage_qt_ctor(g_op_new(0x38));
    g_garage_set_qt(reinterpret_cast<void*>(param_1 + 0x2f8), qt2);
    void* qt3 = g_garage_qt_ctor(g_op_new(0x38));
    g_garage_set_qt(reinterpret_cast<void*>(param_1 + 0x300), qt3);

    g_garage_quadtrees(dst_items,
                       *reinterpret_cast<void**>(param_1 + 0x2e8),
                       *reinterpret_cast<void**>(param_1 + 0x2f0),
                       *reinterpret_cast<void**>(param_1 + 0x2f8),
                       *reinterpret_cast<void**>(param_1 + 0x300));
    const double t3 = now_ms();

    log_msg(SCS_LOG_TYPE_message,
            "FastGarageUpdate: %.1f ms (items=%.1f ms [%llu -%llu +%llu], nodes=%.1f ms [%llu -%llu +%llu], quadtrees=%.1f ms)",
            t3 - t0, t1 - t0,
            static_cast<unsigned long long>(w_item_cnt),
            static_cast<unsigned long long>(rem_item_cnt),
            static_cast<unsigned long long>(add_item_cnt),
            t2 - t1,
            static_cast<unsigned long long>(w_node_cnt),
            static_cast<unsigned long long>(rem_node_cnt),
            static_cast<unsigned long long>(add_node_cnt),
            t3 - t2);
    start_modhash_prewarm_if_needed();
}

static inline void unit_assign_ref(uintptr_t* slot, uintptr_t new_unit) noexcept {
    uintptr_t val = 0;
    if (new_unit) {
        auto* rc = reinterpret_cast<volatile LONG*>(new_unit + 8);
        if (*rc < 0) {
            InterlockedIncrement(rc);
            val = new_unit;
        }
    }
    const uintptr_t old = *slot;
    *slot = val;
    if (old) {
        auto* orc = reinterpret_cast<volatile LONG*>(old + 8);
        const LONG after = InterlockedDecrement(orc);
        if ((static_cast<uint32_t>(after) & 0x1ffffffu) == 0 && g_unit_release) {
            g_unit_release(old);
        }
    }
}

void detour_link_cities(PrismArray<uintptr_t>* cities, PrismArray<uintptr_t>* countries) {
    if (!cities || !countries || !g_unit_get_token || !g_unit_release) {
        g_hook_link_cities.orig<fn_link_cities_t>()(cities, countries);
        return;
    }
    const double t0 = now_ms();

    std::unordered_map<uint64_t, uintptr_t> country_by_tok;
    country_by_tok.reserve(static_cast<size_t>(countries->size) * 2 + 16);
    for (uint64_t i = 0; i < countries->size; ++i) {
        const uintptr_t c = countries->data[i];
        if (!c || *reinterpret_cast<const int32_t*>(c + 8) >= 0) continue;
        uint64_t tok = 0;
        g_unit_get_token(&tok, *reinterpret_cast<const uint32_t*>(c + 0xc), reinterpret_cast<void*>(c));
        country_by_tok.emplace(tok, c);
    }

    uint64_t linked = 0, missing = 0;
    for (uint64_t i = 0; i < cities->size; ++i) {
        const uintptr_t city = cities->data[i];
        const uint64_t want_tok = *reinterpret_cast<const uint64_t*>(city + 0x158);
        auto it = country_by_tok.find(want_tok);
        if (it != country_by_tok.end()) {
            unit_assign_ref(reinterpret_cast<uintptr_t*>(city + 0x160), it->second);
            ++linked;
        } else {
            const uintptr_t cur = *reinterpret_cast<const uintptr_t*>(city + 0x160);
            if (!cur || *reinterpret_cast<const int32_t*>(cur + 8) >= 0) {
                ++missing;
            }
        }
    }

    std::unordered_map<uint64_t, std::vector<uintptr_t>> sister_groups;
    for (uint64_t i = 0; i < cities->size; ++i) {
        const uintptr_t city = cities->data[i];
        const uint64_t key = *reinterpret_cast<const uint64_t*>(city + 0x90);
        if ((key & 0x7fffffffffffffffULL) != 0 && *reinterpret_cast<const uintptr_t*>(city + 0x98) == 0) {
            sister_groups[key].push_back(city);
        }
    }
    for (auto& kv : sister_groups) {
        auto& grp = kv.second;
        if (grp.size() < 2) continue;
        const size_t k = grp.size();
        for (size_t i = 0; i < k; ++i) {
            const uintptr_t cur  = grp[i];
            const uintptr_t next = grp[(i + 1) % k];
            unit_assign_ref(reinterpret_cast<uintptr_t*>(cur + 0x98), next);
        }
    }

    log_msg(SCS_LOG_TYPE_message,
            "FastLinkCities: %.2f ms (cities=%llu, countries=%llu, linked=%llu, missing=%llu)",
            now_ms() - t0,
            static_cast<unsigned long long>(cities->size),
            static_cast<unsigned long long>(countries->size),
            static_cast<unsigned long long>(linked),
            static_cast<unsigned long long>(missing));
}

struct PrefabLoadEntry80 {
    uintptr_t desc_ptr    = 0;
    uintptr_t path_ptr    = 0;
    uint64_t  buf_ptr     = 0;
    uint64_t  job_handle  = 0;
    uint64_t  f_158       = 0;
    uint64_t  f_150       = 0;
    uint64_t  uncomp_size = 0;
    uint64_t  f_140       = 0;
    uint64_t  f_138       = 0;
    uint64_t  f_130       = 0;
};
static_assert(sizeof(PrefabLoadEntry80) == 80, "PrefabLoadEntry80 must be 80 bytes");

struct PrefabStatBuf {
    void*    vt1;
    uint8_t* data1;
    uint64_t size1;
    uint64_t cap1;
    uint8_t  inline1[128];
    void*    vt2;
    uint8_t* data2;
    uint64_t size2;
    uint64_t cap2;
    uint8_t  inline2[64];
};
static_assert(offsetof(PrefabStatBuf, vt2) == 0xa0, "PrefabStatBuf vt2 offset mismatch");
static_assert(offsetof(PrefabStatBuf, data2) == 0xa8, "PrefabStatBuf data2 offset mismatch");
static_assert(offsetof(PrefabStatBuf, size2) == 0xb0, "PrefabStatBuf size2 offset mismatch");

static uint64_t parallel_collect_prefabs_impl(void* out_list, PrismArray<uintptr_t>* prefabs,
                                              size_t path_off, size_t desc_off,
                                              const char* label, TrampolineHook& orig_hook) {
    if (!out_list || !prefabs || !prefabs->data || prefabs->size < 64 ||
        !g_exe_base || !g_prefab_stat_read || !g_prefab_list_push) {
        return orig_hook.orig<fn_collect_prefabs_t>()(out_list, prefabs);
    }

    const uint64_t dev_cnt = *reinterpret_cast<const uint64_t*>(g_exe_base + RVA_ASYNC_DEV_COUNT);
    if (dev_cnt < 5) {
        return orig_hook.orig<fn_collect_prefabs_t>()(out_list, prefabs);
    }
    const uintptr_t dev_tbl = *reinterpret_cast<const uintptr_t*>(g_exe_base + RVA_ASYNC_DEV_TABLE);
    void* async_dev = dev_tbl ? *reinterpret_cast<void* const*>(dev_tbl + 0x20) : nullptr;
    if (!async_dev) {
        return orig_hook.orig<fn_collect_prefabs_t>()(out_list, prefabs);
    }

    const double t0 = now_ms();
    auto* async_vt = *reinterpret_cast<void***>(async_dev);
    using fn_stat_t = uint8_t (*)(void* dev, PrefabStatBuf* out_buf, uintptr_t path_str);
    const auto fn_stat = reinterpret_cast<fn_stat_t>(async_vt[0x30 / 8]);
    const uint64_t stat_key = *reinterpret_cast<const uint64_t*>(g_exe_base + RVA_PREFAB_STAT_KEY);
    void* vt1 = reinterpret_cast<void*>(g_exe_base + RVA_PREFAB_STAT_VT1);
    void* vt2 = reinterpret_cast<void*>(g_exe_base + RVA_PREFAB_STAT_VT2);

    const size_t n = static_cast<size_t>(prefabs->size);
    struct WorkerResult {
        bool valid = false;
        uint64_t aligned_sz = 0;
        PrefabLoadEntry80 entry{};
    };
    std::vector<WorkerResult> results(n);

    const unsigned hw = std::thread::hardware_concurrency();
    const size_t n_threads = std::min<size_t>(std::max<size_t>(hw ? hw : 4, 2), 8);

    auto worker = [&](size_t tid) {
        const size_t begin = (n * tid) / n_threads;
        const size_t end   = (n * (tid + 1)) / n_threads;
        for (size_t i = begin; i < end; ++i) {
            const uintptr_t item = prefabs->data[i];
            if (!item) continue;

            PrefabStatBuf sb{};
            sb.vt1   = vt1;
            sb.data1 = sb.inline1;
            sb.size1 = 0;
            sb.cap1  = 8;
            sb.vt2   = vt2;
            sb.data2 = sb.inline2;
            sb.size2 = 0;
            sb.cap2  = 16;

            if (!fn_stat(async_dev, &sb, item + path_off)) continue;

            uint64_t vals[3] = {0, 0, 0};
            if (g_prefab_stat_read(reinterpret_cast<uint32_t*>(vals), 6, &stat_key, &sb) != 6) continue;

            const uint64_t u198 = vals[0];
            const uint64_t u190 = vals[1];
            const uint64_t u188 = vals[2];
            const uint64_t uncomp = u190 >> 32;
            const uint64_t aligned = (uncomp + 0xFULL) & ~0xFULL;
            if (aligned < uncomp) continue;

            PrefabLoadEntry80 e{};
            e.desc_ptr    = item + desc_off;
            e.path_ptr    = item + path_off;
            e.buf_ptr     = 0;
            e.job_handle  = 0;
            e.f_158       = u198 >> 32;
            e.f_150       = u190 & 0xFFFFFFFFULL;
            e.uncomp_size = uncomp;
            e.f_140       = u188;
            e.f_138       = (u198 >> 8) & 0xFFULL;
            e.f_130       = (u198 & 0xFULL) | (((u198 >> 4) & 0xFULL) << 8);

            results[i].valid      = true;
            results[i].aligned_sz = aligned;
            results[i].entry      = e;
        }
    };

    std::vector<std::thread> threads;
    threads.reserve(n_threads - 1);
    for (size_t t = 1; t < n_threads; ++t) {
        threads.emplace_back(worker, t);
    }
    worker(0);
    for (auto& th : threads) th.join();

    uint64_t total_bytes = 0;
    size_t valid_cnt = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!results[i].valid) continue;
        total_bytes += results[i].aligned_sz;
        g_prefab_list_push(out_list, &results[i].entry);
        ++valid_cnt;
    }

    log_msg(SCS_LOG_TYPE_message,
            "ParallelCollectPrefabs [%s]: %.1f ms (%zu/%zu .ppd files, %.1f MB, %zut)",
            label, now_ms() - t0, valid_cnt, n,
            static_cast<double>(total_bytes) / (1024.0 * 1024.0), n_threads);
    return total_bytes;
}

uint64_t detour_collect_prefabs1(void* out_list, PrismArray<uintptr_t>* prefabs) {
    return parallel_collect_prefabs_impl(out_list, prefabs, 0xd0, 0xe8, "prefabs", g_hook_collect_pref1);
}

uint64_t detour_collect_prefabs2(void* out_list, PrismArray<uintptr_t>* prefabs) {
    return parallel_collect_prefabs_impl(out_list, prefabs, 0x38, 0x78, "extra", g_hook_collect_pref2);
}

}
