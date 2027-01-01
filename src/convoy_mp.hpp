#pragma once
#include "common.hpp"

namespace ets2opt {
struct ModHashDiskEntry {
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    uint64_t hash_u64 = 0;
};

char g_modhash_cache_path[MAX_PATH]{};
std::unordered_map<std::string, ModHashDiskEntry> g_modhash_disk_cache;
std::mutex g_modhash_cache_mutex;

static void load_modhash_disk_cache() {
    if (!g_modhash_cache_path[0]) return;
    FILE* f = std::fopen(g_modhash_cache_path, "rb");
    if (!f) return;

    uint32_t magic = 0, ver = 0, count = 0;
    if (std::fread(&magic, 4, 1, f) != 1 || magic != 0x484D3245U ||
        std::fread(&ver, 4, 1, f) != 1 || ver != 1 ||
        std::fread(&count, 4, 1, f) != 1 || count > 100000) {
        std::fclose(f);
        return;
    }

    std::lock_guard<std::mutex> lock(g_modhash_cache_mutex);
    g_modhash_disk_cache.clear();
    g_modhash_disk_cache.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        ModHashDiskEntry e{};
        uint32_t plen = 0;
        if (std::fread(&e.file_size, 8, 1, f) != 1 ||
            std::fread(&e.mtime, 8, 1, f) != 1 ||
            std::fread(&e.hash_u64, 8, 1, f) != 1 ||
            std::fread(&plen, 4, 1, f) != 1 || plen == 0 || plen > 4096) {
            break;
        }
        std::string path(plen, '\0');
        if (std::fread(path.data(), 1, plen, f) != plen) break;
        g_modhash_disk_cache[std::move(path)] = e;
    }
    std::fclose(f);
    log_msg(SCS_LOG_TYPE_message, "ConvoyModHashCache: loaded %zu cached mod hashes from disk",
            g_modhash_disk_cache.size());
}

static void save_modhash_disk_cache() {
    if (!g_modhash_cache_path[0]) return;
    std::string tmp_path = std::string(g_modhash_cache_path) + ".tmp";
    FILE* f = std::fopen(tmp_path.c_str(), "wb");
    if (!f) return;

    std::lock_guard<std::mutex> lock(g_modhash_cache_mutex);
    const uint32_t magic = 0x484D3245U;
    const uint32_t ver = 1;
    const uint32_t count = static_cast<uint32_t>(g_modhash_disk_cache.size());
    std::fwrite(&magic, 4, 1, f);
    std::fwrite(&ver, 4, 1, f);
    std::fwrite(&count, 4, 1, f);
    for (const auto& kv : g_modhash_disk_cache) {
        const uint32_t plen = static_cast<uint32_t>(kv.first.size());
        std::fwrite(&kv.second.file_size, 8, 1, f);
        std::fwrite(&kv.second.mtime, 8, 1, f);
        std::fwrite(&kv.second.hash_u64, 8, 1, f);
        std::fwrite(&plen, 4, 1, f);
        std::fwrite(kv.first.data(), 1, plen, f);
    }
    std::fclose(f);
    MoveFileExA(tmp_path.c_str(), g_modhash_cache_path, MOVEFILE_REPLACE_EXISTING);
}

static bool utf8_to_wide(const std::string& utf8, std::wstring& out) {
    if (utf8.empty()) return false;
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    return MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
                               out.data(), needed) > 0;
}

static bool has_file_extension(const std::string& path) {
    size_t slash = path.find_last_of("/\\");
    size_t base_start = (slash == std::string::npos) ? 0 : (slash + 1);
    size_t dot = path.find('.', base_start);
    return dot != std::string::npos && dot > base_start;
}

static inline uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static void walk_dir_fingerprint(const std::wstring& dir, uint64_t& file_count,
                                 uint64_t& total_bytes, uint64_t& xor_acc, uint64_t& sum_acc) {
    std::wstring pattern = dir;
    if (!pattern.empty() && pattern.back() != L'\\' && pattern.back() != L'/') {
        pattern.push_back(L'\\');
    }
    pattern.push_back(L'*');

    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &fd,
                                 FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (hf == INVALID_HANDLE_VALUE) return;

    do {
        if (fd.cFileName[0] == L'.' &&
            (fd.cFileName[1] == L'\0' || (fd.cFileName[1] == L'.' && fd.cFileName[2] == L'\0'))) {
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            std::wstring sub = dir;
            if (!sub.empty() && sub.back() != L'\\' && sub.back() != L'/') sub.push_back(L'\\');
            sub.append(fd.cFileName);
            walk_dir_fingerprint(sub, file_count, total_bytes, xor_acc, sum_acc);
        } else {
            const uint64_t fsize = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
            const uint64_t mtime = (static_cast<uint64_t>(fd.ftLastWriteTime.dwHighDateTime) << 32) |
                                   fd.ftLastWriteTime.dwLowDateTime;
            uint64_t name_h = 0xcbf29ce484222325ULL;
            for (const wchar_t* p = fd.cFileName; *p; ++p) {
                name_h ^= static_cast<uint64_t>(*p);
                name_h *= 0x100000001b3ULL;
            }
            const uint64_t entry = splitmix64(fsize ^ (mtime * 0x9e3779b97f4a7c15ULL) ^ name_h);
            ++file_count;
            total_bytes += fsize;
            xor_acc ^= entry;
            sum_acc += entry;
        }
    } while (FindNextFileW(hf, &fd));

    FindClose(hf);
}

static bool compute_dir_fingerprint(const std::wstring& dir, uint64_t& out_size_key, uint64_t& out_mtime_key) {
    uint64_t file_count = 0, total_bytes = 0, xor_acc = 0, sum_acc = 0;
    walk_dir_fingerprint(dir, file_count, total_bytes, xor_acc, sum_acc);
    if (file_count == 0) return false;
    out_size_key  = total_bytes ^ (file_count << 44) ^ 0xD1DF01D000000000ULL;
    out_mtime_key = xor_acc ^ splitmix64(sum_acc);
    return true;
}

static bool resolve_mod_full_path(const PrismString32* elem, std::string& out_path) {
    if (!elem || !elem->data || !elem->data[0] || !g_exe_base) return false;
    auto* game_ptr = *reinterpret_cast<uint8_t**>(g_exe_base + RVA_GLOBAL_GAME_PTR);
    void* mod_mgr  = game_ptr ? *reinterpret_cast<void**>(game_ptr + 0x12d0) : nullptr;
    if (!mod_mgr) return false;
    void** mgr_vtbl = *reinterpret_cast<void***>(mod_mgr);
    if (!mgr_vtbl) return false;

    using fn_resolve_path_t = void* (*)(void* mgr, PrismString32* out_str, const char** name_ptr);
    using fn_str_dtor_t = void (*)(void* str, int deleting_flag);
    auto resolve_path = reinterpret_cast<fn_resolve_path_t>(mgr_vtbl[0x18 / 8]);

    PrismString32 resolved{};
    resolve_path(mod_mgr, &resolved, const_cast<const char**>(&elem->data));
    if (resolved.data && resolved.data[0] != '\0') {
        out_path.assign(resolved.data);
    }
    if (resolved.vtable && resolved.vtable[0]) {
        reinterpret_cast<fn_str_dtor_t>(resolved.vtable[0])(&resolved, 0);
    }
    return !out_path.empty();
}

static std::atomic<bool> g_modhash_async_cancel{false};

static bool compute_file_sha256_xor64(BCRYPT_ALG_HANDLE alg, const std::wstring& wpath, uint64_t& out_hash) {
    HANDLE hf = CreateFileW(wpath.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;

    BCRYPT_HASH_HANDLE hhash = nullptr;
    if (BCryptCreateHash(alg, &hhash, nullptr, 0, nullptr, 0, 0) != 0) {
        CloseHandle(hf);
        return false;
    }

    constexpr size_t kBufSize = 4 * 1024 * 1024;
    std::vector<uint8_t> buf(kBufSize);
    bool ok = true;
    for (;;) {
        if (g_modhash_async_cancel.load(std::memory_order_relaxed)) {
            ok = false;
            break;
        }
        DWORD got = 0;
        if (!ReadFile(hf, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr)) {
            ok = false;
            break;
        }
        if (got == 0) break;
        if (BCryptHashData(hhash, buf.data(), got, 0) != 0) {
            ok = false;
            break;
        }
    }

    uint8_t digest[32]{};
    if (ok && BCryptFinishHash(hhash, digest, sizeof(digest), 0) == 0) {
        uint64_t w[4];
        std::memcpy(w, digest, 32);
        out_hash = w[0] ^ w[1] ^ w[2] ^ w[3];
    } else {
        ok = false;
    }

    BCryptDestroyHash(hhash);
    CloseHandle(hf);
    return ok;
}

static bool modhash_map_contains(uint8_t* self, const PrismString32* mod_name_elem) {
    using fn_map_find_t = void* (*)(void*, const void*);
    uint8_t* cur = self;
    while (cur) {
        void* map_obj = cur + 0x88;
        void** vtbl = *reinterpret_cast<void***>(map_obj);
        if (vtbl && reinterpret_cast<fn_map_find_t>(vtbl[0x38 / 8])(map_obj, mod_name_elem) != nullptr) {
            return true;
        }
        cur = *reinterpret_cast<uint8_t**>(cur + 0x110);
    }
    return false;
}

static bool modhash_inject(uint8_t* self, const PrismString32* mod_name_elem, uint64_t hash_u64) {
    uint8_t* target = *reinterpret_cast<uint8_t**>(self + 0x110);
    const bool is_root = (target == nullptr);
    if (!target) target = self;

    using fn_map_find_t = void* (*)(void*, const void*);
    using fn_map_insert_t = uint8_t (*)(void*, const void*, const uint64_t*);

    void* map_obj = target + 0x88;
    void** map_vtbl = *reinterpret_cast<void***>(map_obj);
    if (!map_vtbl) return false;

    if (reinterpret_cast<fn_map_find_t>(map_vtbl[0x38 / 8])(map_obj, mod_name_elem) != nullptr) {
        return true;
    }

    const uint64_t listener_cnt = *reinterpret_cast<uint64_t*>(self + 0x128);
    if (listener_cnt > 0) {
        void** listeners = *reinterpret_cast<void***>(self + 0x120);
        if (listeners) {
            using fn_listener_t = void (*)(void*, const void*, uint64_t, bool);
            *(self + 0x140) = 1;
            for (uint64_t i = 0; i < listener_cnt; ++i) {
                void* l = listeners[i];
                if (l) {
                    void** lvtbl = *reinterpret_cast<void***>(l);
                    if (lvtbl && lvtbl[1]) {
                        reinterpret_cast<fn_listener_t>(lvtbl[1])(l, mod_name_elem, hash_u64, is_root);
                    }
                }
            }
            *(self + 0x140) = 0;
        }
    }

    return reinterpret_cast<fn_map_insert_t>(map_vtbl[0xF8 / 8])(map_obj, mod_name_elem, &hash_u64) != 0;
}

struct AsyncColdJob {
    std::string mod_name;
    std::string path_utf8;
    std::wstring wpath;
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    uint64_t hash_u64 = 0;
    bool ok = false;
};

struct AsyncModHashState {
    std::atomic<bool> running{false};
    std::atomic<bool> completed{false};
    std::thread coordinator;
    std::vector<AsyncColdJob> jobs;
    double start_ms = 0.0;
    uint32_t num_threads = 0;

    void shutdown() {
        g_modhash_async_cancel.store(true, std::memory_order_release);
        if (coordinator.joinable()) {
            coordinator.join();
        }
        jobs.clear();
        running.store(false, std::memory_order_release);
        completed.store(false, std::memory_order_release);
    }
};

AsyncModHashState g_async_modhash;
AsyncModHashState g_prewarm_modhash;
std::atomic<bool> g_prewarm_defer_logged{false};
thread_local bool tl_sync_modhash = false;
thread_local bool tl_in_create_mods_ctx = false;
std::unordered_set<std::string> g_modhash_sync_attempted;
std::mutex g_modhash_sync_mutex;

static inline void keep_window_alive_no_dispatch() {
    using fn_peek_msg_w_t = BOOL (WINAPI*)(LPMSG, HWND, UINT, UINT, UINT);
    static const fn_peek_msg_w_t p_peek = []() -> fn_peek_msg_w_t {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        return u32 ? reinterpret_cast<fn_peek_msg_w_t>(GetProcAddress(u32, "PeekMessageW")) : nullptr;
    }();
    if (p_peek) {
        MSG msg{};
        p_peek(&msg, nullptr, 0, 0, PM_NOREMOVE);
    }
}

static bool start_modhash_prewarm_if_needed() {
    if (!g_exe_base) return false;
    if (g_prewarm_modhash.running.load(std::memory_order_acquire)) return true;

    if (g_prewarm_modhash.coordinator.joinable()) {
        g_prewarm_modhash.coordinator.join();
    }

    auto* game_ptr = *reinterpret_cast<uint8_t**>(g_exe_base + RVA_GLOBAL_GAME_PTR);
    auto* mod_mgr  = game_ptr ? *reinterpret_cast<uint8_t**>(game_ptr + 0x12d0) : nullptr;
    if (!mod_mgr) return false;

    const uint64_t mod_cnt = *reinterpret_cast<uint64_t*>(mod_mgr + 0x130);
    auto** mod_arr         = *reinterpret_cast<uint8_t***>(mod_mgr + 0x128);
    void* reg              = mod_mgr + 0x60;
    void** reg_vtbl        = *reinterpret_cast<void***>(reg);
    using fn_mod_lookup_t  = uint8_t* (*)(void*, const void*);
    auto mod_lookup        = (reg_vtbl && reg_vtbl[0x48 / 8])
        ? reinterpret_cast<fn_mod_lookup_t>(reg_vtbl[0x48 / 8])
        : nullptr;
    if (!mod_arr || !mod_lookup || mod_cnt == 0) return false;

    std::vector<AsyncColdJob> cold_jobs;
    for (uint64_t i = 0; i < mod_cnt; ++i) {
        uint8_t* entry = mod_arr[i];
        if (!entry) continue;
        uint8_t* info = mod_lookup(reg, entry + 0x10);
        if (!info || info[0x40] == 0) continue;

        const auto* elem = reinterpret_cast<const PrismString32*>(entry + 0x10);
        if (!elem->data || !elem->data[0]) continue;

        std::string full_path;
        if (!resolve_mod_full_path(elem, full_path) || !has_file_extension(full_path)) continue;

        std::wstring wpath;
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!utf8_to_wide(full_path, wpath) ||
            !GetFileAttributesExW(wpath.c_str(), GetFileExInfoStandard, &fad) ||
            (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            continue;
        }

        const uint64_t fsize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        const uint64_t mtime = (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                               fad.ftLastWriteTime.dwLowDateTime;
        if (fsize == 0) continue;

        bool cached = false;
        {
            std::lock_guard<std::mutex> lock(g_modhash_cache_mutex);
            auto it = g_modhash_disk_cache.find(full_path);
            if (it != g_modhash_disk_cache.end() &&
                it->second.file_size == fsize &&
                it->second.mtime == mtime) {
                cached = true;
            }
        }
        if (!cached) {
            cold_jobs.push_back(AsyncColdJob{
                std::string(elem->data), std::move(full_path), std::move(wpath),
                fsize, mtime, 0, false});
        }
    }

    if (cold_jobs.empty()) return false;

    unsigned hw = std::thread::hardware_concurrency();
    if (hw < 2) hw = 2;
    if (hw > 4) hw = 4;
    const uint32_t num_threads = static_cast<uint32_t>(
        std::min<size_t>(cold_jobs.size(), static_cast<size_t>(hw)));

    g_modhash_async_cancel.store(false, std::memory_order_release);
    g_prewarm_modhash.jobs = std::move(cold_jobs);
    g_prewarm_modhash.start_ms = now_ms();
    g_prewarm_modhash.num_threads = num_threads;
    g_prewarm_modhash.completed.store(false, std::memory_order_release);
    g_prewarm_modhash.running.store(true, std::memory_order_release);

    log_msg(SCS_LOG_TYPE_message,
            "ConvoyModHashPrewarm: starting background hash of %zu cold mods [%u threads]",
            g_prewarm_modhash.jobs.size(), num_threads);

    g_prewarm_modhash.coordinator = std::thread([num_threads]() {
        BCRYPT_ALG_HANDLE alg = nullptr;
        uint32_t hashed_cnt = 0;
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
            std::atomic<size_t> next_job{0};
            std::atomic<uint32_t> ok_cnt{0};
            std::vector<std::thread> workers;
            workers.reserve(num_threads);
            for (uint32_t t = 0; t < num_threads; ++t) {
                workers.emplace_back([alg, &next_job, &ok_cnt]() {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
                    for (;;) {
                        if (g_modhash_async_cancel.load(std::memory_order_relaxed)) break;
                        const size_t j = next_job.fetch_add(1, std::memory_order_relaxed);
                        if (j >= g_prewarm_modhash.jobs.size()) break;
                        auto& job = g_prewarm_modhash.jobs[j];
                        if (compute_file_sha256_xor64(alg, job.wpath, job.hash_u64)) {
                            job.ok = true;
                            {
                                std::lock_guard<std::mutex> lock(g_modhash_cache_mutex);
                                g_modhash_disk_cache[job.path_utf8] =
                                    ModHashDiskEntry{job.file_size, job.mtime, job.hash_u64};
                            }
                            ok_cnt.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
            }
            for (auto& w : workers) w.join();
            BCryptCloseAlgorithmProvider(alg, 0);
            hashed_cnt = ok_cnt.load(std::memory_order_relaxed);
        }

        if (hashed_cnt > 0 && !g_modhash_async_cancel.load(std::memory_order_relaxed)) {
            save_modhash_disk_cache();
            log_msg(SCS_LOG_TYPE_message,
                    "ConvoyModHashPrewarm: cached %u cold mods in %.1f ms [%u threads] (0 ms UI stall)",
                    hashed_cnt, now_ms() - g_prewarm_modhash.start_ms, num_threads);
        }

        g_prewarm_defer_logged.store(false, std::memory_order_relaxed);
        g_prewarm_modhash.completed.store(true, std::memory_order_release);
        g_prewarm_modhash.running.store(false, std::memory_order_release);
    });
    return true;
}

uint8_t detour_modhash_tick(void* self_ptr, int64_t* deadline) {
    if (!self_ptr || !g_exe_base) {
        return g_hook_modhash.orig<fn_modhash_tick_t>()(self_ptr, deadline);
    }

    auto* s = reinterpret_cast<uint8_t*>(self_ptr);
    const uint64_t cur_idx   = *reinterpret_cast<uint64_t*>(s + 0x60);
    const uint64_t total_cnt = *reinterpret_cast<uint64_t*>(s + 0x18);
    void* active_dev         = *reinterpret_cast<void**>(s + 0x00);
    const int64_t file_idx   = *reinterpret_cast<int64_t*>(s + 0x68);
    const bool force_sync    = tl_sync_modhash;

    if (g_async_modhash.running.load(std::memory_order_acquire)) {
        if (!force_sync && !g_async_modhash.completed.load(std::memory_order_acquire)) {
            return 0;
        }
        if (g_async_modhash.coordinator.joinable()) {
            g_async_modhash.coordinator.join();
        }

        uint32_t parallel_hashed = 0;
        bool cache_dirty = false;
        auto* elems = *reinterpret_cast<PrismString32**>(s + 0x10);

        {
            std::lock_guard<std::mutex> lock(g_modhash_cache_mutex);
            for (const auto& job : g_async_modhash.jobs) {
                if (!job.ok) continue;
                g_modhash_disk_cache[job.path_utf8] =
                    ModHashDiskEntry{job.file_size, job.mtime, job.hash_u64};
                cache_dirty = true;
            }
        }
        if (cache_dirty) {
            save_modhash_disk_cache();
        }

        if (elems && cur_idx < total_cnt) {
            std::unordered_map<std::string, uint64_t> done_map;
            done_map.reserve(g_async_modhash.jobs.size());
            for (const auto& job : g_async_modhash.jobs) {
                if (job.ok) done_map[job.mod_name] = job.hash_u64;
            }
            for (uint64_t i = cur_idx; i < total_cnt; ++i) {
                const PrismString32* elem = &elems[i];
                if (!elem->data || !elem->data[0]) continue;
                if (modhash_map_contains(s, elem)) continue;
                auto it = done_map.find(elem->data);
                if (it != done_map.end()) {
                    if (modhash_inject(s, elem, it->second)) {
                        ++parallel_hashed;
                    }
                }
            }
        }

        log_msg(SCS_LOG_TYPE_message,
                "ConvoyModHash (async): hashed %u mods in %.1f ms [%u threads] (0 ms UI stall)",
                parallel_hashed, now_ms() - g_async_modhash.start_ms, g_async_modhash.num_threads);

        g_async_modhash.jobs.clear();
        g_async_modhash.running.store(false, std::memory_order_release);
        g_async_modhash.completed.store(false, std::memory_order_release);
    }

    if (cur_idx < total_cnt && active_dev == nullptr && file_idx == -1) {
        auto* game_ptr = *reinterpret_cast<uint8_t**>(g_exe_base + RVA_GLOBAL_GAME_PTR);
        void* mod_mgr  = game_ptr ? *reinterpret_cast<void**>(game_ptr + 0x12d0) : nullptr;
        auto* elems    = *reinterpret_cast<PrismString32**>(s + 0x10);

        if (mod_mgr && elems) {
            void** mgr_vtbl = *reinterpret_cast<void***>(mod_mgr);
            using fn_resolve_path_t = void* (*)(void* mgr, PrismString32* out_path, const char** name_ptr);
            using fn_str_dtor_t = void (*)(void* str, int deleting_flag);
            auto resolve_path = reinterpret_cast<fn_resolve_path_t>(mgr_vtbl[0x18 / 8]);

            const double t0 = now_ms();
            uint32_t disk_hits = 0;
            uint32_t already_in_ram = 0;
            uint32_t fallthrough_cnt = 0;
            std::string fallthrough_sample;
            std::vector<AsyncColdJob> cold_jobs;

            auto note_fallthrough = [&](const char* name, const char* reason) {
                ++fallthrough_cnt;
                if (fallthrough_cnt <= 5) {
                    if (!fallthrough_sample.empty()) fallthrough_sample += ", ";
                    fallthrough_sample += (name ? name : "?");
                    fallthrough_sample += "(";
                    fallthrough_sample += reason;
                    fallthrough_sample += ")";
                }
            };

            for (uint64_t i = cur_idx; i < total_cnt; ++i) {
                const PrismString32* elem = &elems[i];
                if (modhash_map_contains(s, elem)) {
                    ++already_in_ram;
                    continue;
                }
                if (!elem->data || !elem->data[0]) continue;

                PrismString32 resolved{};
                resolve_path(mod_mgr, &resolved, const_cast<const char**>(&elem->data));
                std::string full_path;
                if (resolved.data && resolved.data[0] != '\0') {
                    full_path.assign(resolved.data);
                }
                if (resolved.vtable && resolved.vtable[0]) {
                    reinterpret_cast<fn_str_dtor_t>(resolved.vtable[0])(&resolved, 0);
                }

                if (full_path.empty()) {
                    note_fallthrough(elem->data, "no_path");
                    continue;
                }

                std::wstring wpath;
                if (!utf8_to_wide(full_path, wpath)) {
                    note_fallthrough(elem->data, "utf8");
                    continue;
                }

                WIN32_FILE_ATTRIBUTE_DATA fad{};
                if (!GetFileAttributesExW(wpath.c_str(), GetFileExInfoStandard, &fad)) {
                    note_fallthrough(elem->data, "stat");
                    continue;
                }

                const bool is_dir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                uint64_t fsize = 0;
                uint64_t mtime = 0;
                if (is_dir) {
                    if (!compute_dir_fingerprint(wpath, fsize, mtime)) {
                        note_fallthrough(elem->data, "empty_dir");
                        continue;
                    }
                } else {
                    if (!has_file_extension(full_path)) {
                        note_fallthrough(elem->data, "no_ext");
                        continue;
                    }
                    fsize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
                    mtime = (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                            fad.ftLastWriteTime.dwLowDateTime;
                    if (fsize == 0) {
                        note_fallthrough(elem->data, "zero_sz");
                        continue;
                    }
                }

                uint64_t cached_hash = 0;
                bool found = false;
                {
                    std::lock_guard<std::mutex> lock(g_modhash_cache_mutex);
                    auto it = g_modhash_disk_cache.find(full_path);
                    if (it != g_modhash_disk_cache.end() &&
                        it->second.file_size == fsize &&
                        it->second.mtime == mtime) {
                        cached_hash = it->second.hash_u64;
                        found = true;
                    }
                }

                if (found) {
                    if (modhash_inject(s, elem, cached_hash)) {
                        ++disk_hits;
                    }
                } else if (!is_dir) {
                    cold_jobs.push_back(AsyncColdJob{
                        std::string(elem->data), std::move(full_path), std::move(wpath),
                        fsize, mtime, 0, false});
                } else {
                    note_fallthrough(elem->data, "cold_dir");
                }
            }

            if (!cold_jobs.empty()) {
                unsigned hw = std::thread::hardware_concurrency();
                if (hw < 2) hw = 2;
                if (hw > 8) hw = 8;
                const uint32_t num_threads = static_cast<uint32_t>(
                    std::min<size_t>(cold_jobs.size(), static_cast<size_t>(hw)));

                if (force_sync) {
                    const double sync_t0 = now_ms();
                    g_modhash_async_cancel.store(false, std::memory_order_release);
                    BCRYPT_ALG_HANDLE alg = nullptr;
                    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
                        std::atomic<size_t> next_job{0};
                        std::atomic<uint32_t> remaining{num_threads};
                        std::vector<std::thread> workers;
                        workers.reserve(num_threads);
                        for (uint32_t t = 0; t < num_threads; ++t) {
                            workers.emplace_back([alg, &next_job, &cold_jobs, &remaining]() {
                                for (;;) {
                                    if (g_modhash_async_cancel.load(std::memory_order_relaxed)) break;
                                    const size_t j = next_job.fetch_add(1, std::memory_order_relaxed);
                                    if (j >= cold_jobs.size()) break;
                                    auto& job = cold_jobs[j];
                                    job.ok = compute_file_sha256_xor64(alg, job.wpath, job.hash_u64);
                                }
                                remaining.fetch_sub(1, std::memory_order_release);
                            });
                        }
                        while (remaining.load(std::memory_order_acquire) > 0) {
                            keep_window_alive_no_dispatch();
                            Sleep(25);
                        }
                        for (auto& w : workers) w.join();
                        BCryptCloseAlgorithmProvider(alg, 0);
                    }

                    uint32_t parallel_hashed = 0;
                    bool cache_dirty = false;
                    {
                        std::lock_guard<std::mutex> lock(g_modhash_cache_mutex);
                        for (const auto& job : cold_jobs) {
                            if (!job.ok) continue;
                            g_modhash_disk_cache[job.path_utf8] =
                                ModHashDiskEntry{job.file_size, job.mtime, job.hash_u64};
                            cache_dirty = true;
                        }
                    }
                    if (cache_dirty) {
                        save_modhash_disk_cache();
                    }

                    std::unordered_map<std::string, uint64_t> done_map;
                    done_map.reserve(cold_jobs.size());
                    for (const auto& job : cold_jobs) {
                        if (job.ok) done_map[job.mod_name] = job.hash_u64;
                    }
                    for (uint64_t i = cur_idx; i < total_cnt; ++i) {
                        const PrismString32* elem = &elems[i];
                        if (!elem->data || !elem->data[0]) continue;
                        if (modhash_map_contains(s, elem)) continue;
                        auto it = done_map.find(elem->data);
                        if (it != done_map.end()) {
                            if (modhash_inject(s, elem, it->second)) {
                                ++parallel_hashed;
                            }
                        }
                    }

                    log_msg(SCS_LOG_TYPE_message,
                            "ConvoyModHash (sync): hashed %u mods in %.1f ms (disk_hits=%u, threads=%u, ram=%u, fallthrough=%u)",
                            parallel_hashed, now_ms() - sync_t0, disk_hits, num_threads,
                            already_in_ram, fallthrough_cnt);
                    return g_hook_modhash.orig<fn_modhash_tick_t>()(self_ptr, deadline);
                }

                if (g_async_modhash.coordinator.joinable()) {
                    g_async_modhash.coordinator.join();
                }
                g_modhash_async_cancel.store(false, std::memory_order_release);
                g_async_modhash.jobs = std::move(cold_jobs);
                g_async_modhash.start_ms = now_ms();
                g_async_modhash.num_threads = num_threads;
                g_async_modhash.completed.store(false, std::memory_order_release);
                g_async_modhash.running.store(true, std::memory_order_release);

                log_msg(SCS_LOG_TYPE_message,
                        "ConvoyModHash: %llu mods scanned in %.1f ms (disk_hits=%u, cold_async=%zu [%u threads], ram=%u, fallthrough=%u%s%s)",
                        static_cast<unsigned long long>(total_cnt - cur_idx), now_ms() - t0,
                        disk_hits, g_async_modhash.jobs.size(), num_threads, already_in_ram,
                        fallthrough_cnt, fallthrough_cnt ? " [" : "",
                        fallthrough_cnt ? (fallthrough_sample + "]").c_str() : "");

                g_async_modhash.coordinator = std::thread([num_threads]() {
                    BCRYPT_ALG_HANDLE alg = nullptr;
                    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
                        std::atomic<size_t> next_job{0};
                        std::vector<std::thread> workers;
                        workers.reserve(num_threads);
                        for (uint32_t t = 0; t < num_threads; ++t) {
                            workers.emplace_back([alg, &next_job]() {
                                for (;;) {
                                    if (g_modhash_async_cancel.load(std::memory_order_relaxed)) break;
                                    const size_t j = next_job.fetch_add(1, std::memory_order_relaxed);
                                    if (j >= g_async_modhash.jobs.size()) break;
                                    auto& job = g_async_modhash.jobs[j];
                                    job.ok = compute_file_sha256_xor64(alg, job.wpath, job.hash_u64);
                                }
                            });
                        }
                        for (auto& w : workers) w.join();
                        BCryptCloseAlgorithmProvider(alg, 0);
                    }
                    g_async_modhash.completed.store(true, std::memory_order_release);
                });

                return 0;
            }

            if (disk_hits > 0 || fallthrough_cnt > 0) {
                log_msg(SCS_LOG_TYPE_message,
                        "ConvoyModHash: %llu mods processed in %.1f ms (disk_cache_hits=%u, parallel_hashed=0 [async], already_in_ram=%u, fallthrough=%u%s%s)",
                        static_cast<unsigned long long>(total_cnt - cur_idx), now_ms() - t0,
                        disk_hits, already_in_ram, fallthrough_cnt,
                        fallthrough_cnt ? " [" : "",
                        fallthrough_cnt ? (fallthrough_sample + "]").c_str() : "");
            }
        }
    }

    return g_hook_modhash.orig<fn_modhash_tick_t>()(self_ptr, deadline);
}

uint8_t detour_modhash_finish(void* self_ptr) {
    if (!self_ptr || !g_exe_base) {
        return g_hook_modhash_finish.orig<fn_modhash_finish_t>()(self_ptr);
    }

    auto* s = reinterpret_cast<uint8_t*>(self_ptr);
    const uint64_t idx       = *reinterpret_cast<uint64_t*>(s + 0x60);
    const uint64_t total_cnt = *reinterpret_cast<uint64_t*>(s + 0x18);
    auto* elems              = *reinterpret_cast<PrismString32**>(s + 0x10);
    const PrismString32* elem = (elems && idx < total_cnt) ? &elems[idx] : nullptr;

    std::string full_path;
    if (elem) {
        resolve_mod_full_path(elem, full_path);
    }

    const uint8_t ok = g_hook_modhash_finish.orig<fn_modhash_finish_t>()(self_ptr);
    if (ok && elem && !full_path.empty()) {
        std::wstring wpath;
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (utf8_to_wide(full_path, wpath) &&
            GetFileAttributesExW(wpath.c_str(), GetFileExInfoStandard, &fad) &&
            (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            uint64_t fsize = 0, mtime = 0;
            if (compute_dir_fingerprint(wpath, fsize, mtime)) {
                uint8_t* target = *reinterpret_cast<uint8_t**>(s + 0x110);
                if (!target) target = s;
                void* map_obj = target + 0x88;
                void** map_vtbl = *reinterpret_cast<void***>(map_obj);
                if (map_vtbl) {
                    using fn_map_find_t = uint64_t* (*)(void*, const void*);
                    const uint64_t* found_hash =
                        reinterpret_cast<fn_map_find_t>(map_vtbl[0x38 / 8])(map_obj, elem);
                    if (found_hash) {
                        {
                            std::lock_guard<std::mutex> lock(g_modhash_cache_mutex);
                            g_modhash_disk_cache[full_path] =
                                ModHashDiskEntry{fsize, mtime, *found_hash};
                        }
                        save_modhash_disk_cache();
                        log_msg(SCS_LOG_TYPE_message,
                                "ConvoyModHashCache: cached unpacked folder mod '%s'",
                                elem->data ? elem->data : "");
                    }
                }
            }
        }
    }
    return ok;
}

uint64_t detour_mp_create_mods_ctx(void* mp_mgr, void* dlc_ctx, void* mods_ctx, void* tag) {
    const uintptr_t ret_addr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    const uintptr_t ret_rva  = (g_exe_base && ret_addr > g_exe_base) ? (ret_addr - g_exe_base) : 0;
    const bool is_lobby_enter = (ret_rva >= 0x016aaa20ULL && ret_rva < 0x016ab100ULL);

    if (!tl_in_create_mods_ctx && mp_mgr && mods_ctx && g_exe_base) {
        struct ReentryGuard {
            bool& flag;
            ~ReentryGuard() { flag = false; }
        };
        tl_in_create_mods_ctx = true;
        ReentryGuard guard{tl_in_create_mods_ctx};

        const double t0 = now_ms();
        auto* m = static_cast<uint8_t*>(mp_mgr);
        uint8_t* primary = *reinterpret_cast<uint8_t**>(m + 0x738);
        auto* game_ptr   = *reinterpret_cast<uint8_t**>(g_exe_base + RVA_GLOBAL_GAME_PTR);
        auto* mod_mgr    = game_ptr ? *reinterpret_cast<uint8_t**>(game_ptr + 0x12d0) : nullptr;

        if (primary && mod_mgr) {
            const uint64_t mod_cnt = *reinterpret_cast<uint64_t*>(mod_mgr + 0x130);
            auto** mod_arr         = *reinterpret_cast<uint8_t***>(mod_mgr + 0x128);
            void* reg              = mod_mgr + 0x60;
            void** reg_vtbl        = *reinterpret_cast<void***>(reg);
            using fn_mod_lookup_t  = uint8_t* (*)(void*, const void*);
            auto mod_lookup        = (reg_vtbl && reg_vtbl[0x48 / 8])
                ? reinterpret_cast<fn_mod_lookup_t>(reg_vtbl[0x48 / 8])
                : nullptr;

            auto scan_and_inject = [&](uint32_t& out_hits,
                                       std::vector<std::string>& out_missing_files,
                                       std::vector<std::string>& out_missing_other) {
                out_hits = 0;
                out_missing_files.clear();
                out_missing_other.clear();
                if (!mod_arr || !mod_lookup) return;

                for (uint64_t i = 0; i < mod_cnt; ++i) {
                    uint8_t* entry = mod_arr[i];
                    if (!entry) continue;
                    uint8_t* info = mod_lookup(reg, entry + 0x10);
                    if (!info || info[0x40] == 0) continue;

                    const auto* elem = reinterpret_cast<const PrismString32*>(entry + 0x10);
                    if (!elem->data || !elem->data[0]) continue;
                    if (modhash_map_contains(primary, elem)) continue;

                    bool injected = false;
                    bool is_disk_file = false;
                    std::string full_path;
                    if (resolve_mod_full_path(elem, full_path)) {
                        std::wstring wpath;
                        WIN32_FILE_ATTRIBUTE_DATA fad{};
                        if (utf8_to_wide(full_path, wpath) &&
                            GetFileAttributesExW(wpath.c_str(), GetFileExInfoStandard, &fad)) {
                            const bool is_dir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                            uint64_t fsize = 0, mtime = 0;
                            bool stat_ok = false;
                            if (is_dir) {
                                stat_ok = compute_dir_fingerprint(wpath, fsize, mtime);
                            } else if (has_file_extension(full_path)) {
                                fsize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
                                mtime = (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                                        fad.ftLastWriteTime.dwLowDateTime;
                                stat_ok = (fsize > 0);
                                is_disk_file = stat_ok;
                            }
                            if (stat_ok) {
                                uint64_t cached_hash = 0;
                                bool found = false;
                                {
                                    std::lock_guard<std::mutex> lock(g_modhash_cache_mutex);
                                    auto it = g_modhash_disk_cache.find(full_path);
                                    if (it != g_modhash_disk_cache.end() &&
                                        it->second.file_size == fsize &&
                                        it->second.mtime == mtime) {
                                        cached_hash = it->second.hash_u64;
                                        found = true;
                                    }
                                }
                                if (found && modhash_inject(primary, elem, cached_hash)) {
                                    ++out_hits;
                                    injected = true;
                                }
                            }
                        }
                    }

                    if (!injected) {
                        if (is_disk_file) {
                            out_missing_files.emplace_back(elem->data);
                        } else {
                            std::lock_guard<std::mutex> lock(g_modhash_sync_mutex);
                            if (g_modhash_sync_attempted.find(elem->data) == g_modhash_sync_attempted.end()) {
                                out_missing_other.emplace_back(elem->data);
                            }
                        }
                    }
                }
            };

            uint32_t cache_hits = 0;
            std::vector<std::string> missing_files;
            std::vector<std::string> missing_other;
            scan_and_inject(cache_hits, missing_files, missing_other);

            if (!missing_files.empty()) {
                start_modhash_prewarm_if_needed();
                if (!is_lobby_enter) {
                    if (!g_prewarm_defer_logged.exchange(true, std::memory_order_relaxed)) {
                        log_msg(SCS_LOG_TYPE_message,
                                "ConvoyJoinModHashFix: %zu cold mods hashing in background (non-blocking browser, disk_hits=%u)",
                                missing_files.size(), cache_hits);
                    }
                    return g_hook_mp_create_mods_ctx.orig<fn_mp_create_mods_ctx_t>()(mp_mgr, dlc_ctx, mods_ctx, tag);
                }

                while (g_prewarm_modhash.running.load(std::memory_order_acquire)) {
                    keep_window_alive_no_dispatch();
                    Sleep(25);
                }
                uint32_t extra_hits = 0;
                scan_and_inject(extra_hits, missing_files, missing_other);
                cache_hits += extra_hits;
            }

            if (!missing_other.empty() && g_mp_calc_mod_hashes) {
                {
                    std::lock_guard<std::mutex> lock(g_modhash_sync_mutex);
                    for (const auto& name : missing_other) {
                        g_modhash_sync_attempted.insert(name);
                    }
                }
                struct SyncFlagGuard {
                    bool& flag;
                    bool prev;
                    ~SyncFlagGuard() { flag = prev; }
                };
                const bool prev_sync = tl_sync_modhash;
                tl_sync_modhash = true;
                {
                    SyncFlagGuard sguard{tl_sync_modhash, prev_sync};
                    g_mp_calc_mod_hashes(mp_mgr);
                }
            }

            if (cache_hits > 0 || !missing_other.empty()) {
                log_msg(SCS_LOG_TYPE_message,
                        "ConvoyJoinModHashFix: populated primary ModHasher in %.1f ms (disk_hits=%u, sync_hashed=%zu)",
                        now_ms() - t0, cache_hits, missing_other.size());
            }
        }
    }

    return g_hook_mp_create_mods_ctx.orig<fn_mp_create_mods_ctx_t>()(mp_mgr, dlc_ctx, mods_ctx, tag);
}

std::atomic<bool>   g_mp_was_loading{false};
std::atomic<double> g_mp_last_load_end_ms{0.0};

static const char* mp_reason_name(uint8_t r) {
    switch (r) {
        case 0x01: return "lobby_init_failed";
        case 0x02: return "lobby_enter_failed";
        case 0x03: return "lobby_non_existent";
        case 0x04: return "lobby_full";
        case 0x05: return "ban_check_failed_global";
        case 0x06: return "client_connection_failed";
        case 0x07: return "client_disconnected (timeout/conn_closed)";
        case 0x08: return "server_disconnected";
        case 0x09: return "user_left (voluntary)";
        case 0x0a: return "user_timeout";
        case 0x0b: return "lobby_kicked";
        case 0x0c: return "user_kicked";
        case 0x0d: return "user_banned";
        case 0x0e: return "session_data_init_failed";
        case 0x0f: return "mandatory_accessory_mismatch";
        case 0x10: return "replication_register_failed";
        case 0x11: return "replication_alloc_failed";
        case 0x14: return "duplicate_entity_desync";
        case 0x15: return "missing_entity_desync";
        case 0x17: return "client_disconnected_by_server";
        case 0x18: return "session_closed";
        case 0x19: return "password_check_failed";
        case 0x1a: return "data_check_failed";
        case 0x1b: return "ban_check_failed";
        case 0x1c: return "ban_check_failed_global_2";
        case 0x1d: return "accepted_invite";
        case 0x1e: return "server_auth_failed";
        case 0x20: return "max_player_exceeded";
        case 0x22: return "load_blocked (g_convoy_allow_load=0)";
        default:   return "unknown/system";
    }
}

void detour_mp_client_update(void* client_ptr) {
    if (client_ptr && g_exe_base) {
        auto* mp_mgr = *reinterpret_cast<uint8_t**>(g_exe_base + RVA_GLOBAL_MPMGR_PTR);
        if (mp_mgr) {
            const bool is_loading = (mp_mgr[0x28] != 0);
            const double now = now_ms();
            if (is_loading) {
                if (!g_mp_was_loading.exchange(true, std::memory_order_relaxed)) {
                    log_msg(SCS_LOG_TYPE_message,
                            "ConvoyLoadDiag: save load started while in Convoy (allow_load=%u, state=%u)",
                            static_cast<unsigned>(mp_mgr[0x29a]), static_cast<unsigned>(mp_mgr[0x0b]));
                }
            } else if (g_mp_was_loading.exchange(false, std::memory_order_relaxed)) {
                g_mp_last_load_end_ms.store(now, std::memory_order_relaxed);
                log_msg(SCS_LOG_TYPE_message,
                        "ConvoyLoadDiag: save load finished while in Convoy (applying 5s keepalive grace)");
            }

            const double last_end = g_mp_last_load_end_ms.load(std::memory_order_relaxed);
            if (!is_loading && last_end > 0.0 && (now - last_end) < 5000.0) {
                using fn_get_time_t = int64_t* (*)(void* mgr, int64_t* out_us);
                void** vtbl = *reinterpret_cast<void***>(mp_mgr);
                if (vtbl && vtbl[0x58 / 8]) {
                    int64_t cur_us = 0;
                    int64_t* res = reinterpret_cast<fn_get_time_t>(vtbl[0x58 / 8])(mp_mgr, &cur_us);
                    if (res) {
                        *reinterpret_cast<int64_t*>(static_cast<uint8_t*>(client_ptr) + 0x2238) = *res;
                    }
                }
            }
        }
    }
    g_hook_mp_client_upd.orig<fn_mp_client_update_t>()(client_ptr);
}

void detour_mp_session_close(void* mp_mgr_ptr, uint8_t reason) {
    if (mp_mgr_ptr) {
        auto* m = static_cast<uint8_t*>(mp_mgr_ptr);
        const uint8_t state      = m[0x0b];
        const uint8_t existing_r = m[0x0c];
        const uint8_t load_flags = m[0x28];
        const uint8_t allow_load = m[0x29a];
        uint32_t conn_reason = 0;
        uint8_t conn_state = 0;
        int16_t client_id = -1;
        auto* client = *reinterpret_cast<uint8_t**>(m + 0x10);
        if (client) {
            client_id   = *reinterpret_cast<int16_t*>(client + 0x48);
            conn_state  = client[200];
            conn_reason = *reinterpret_cast<uint32_t*>(client + 0x42f4);
        }
        uint64_t lobby_id = 0;
        auto* lobby_info = *reinterpret_cast<uint8_t**>(m + 0x38);
        if (lobby_info) {
            lobby_id = *reinterpret_cast<uint64_t*>(lobby_info + 8);
        }
        const double last_end = g_mp_last_load_end_ms.load(std::memory_order_relaxed);
        const double since_load = (last_end > 0.0) ? (now_ms() - last_end) : -1.0;

        if (existing_r == 0 && (state >= 4 && state <= 9)) {
            log_msg(SCS_LOG_TYPE_message,
                    "ConvoyDisconnectDiag: reason=0x%02x (%s) | conn_reason=%u conn_state=%u client_id=%d | allow_load=%u loading=%u since_load=%.0fms lobby=%llu",
                    static_cast<unsigned>(reason), mp_reason_name(reason),
                    conn_reason, static_cast<unsigned>(conn_state), static_cast<int>(client_id),
                    static_cast<unsigned>(allow_load), static_cast<unsigned>(load_flags),
                    since_load, static_cast<unsigned long long>(lobby_id));
        }
    }
    g_hook_mp_sess_close.orig<fn_mp_session_close_t>()(mp_mgr_ptr, reason);
}

static const char* econ_reset_caller_name(uintptr_t ret_rva) {
    switch (ret_rva) {
        case 0x0087ce79: return "explicit_override (g_force_economy_reset)";
        case 0x0087cf33: return "company_mismatch (dynamic prefab/company hash)";
        case 0x0087d5c9: return "invalid_active_job_or_truck_state";
        case 0x0087e9d7: return "bad_freight_market_offer (illegal_trailer/missing_target)";
        case 0x0087f85e: return "orphaned_depot_entry (already pruned from economy+0x1d68)";
        case 0x0088169f: return "save_version_changed";
        case 0x008816c2: return "missing_referenced_object";
        case 0x00acf463: return "console_or_ui_reset";
        default:         return "other_caller";
    }
}

uint64_t detour_economy_reset(void* game_state, void* economy) {
    const uintptr_t ret_addr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    const uintptr_t ret_rva  = (g_exe_base && ret_addr > g_exe_base) ? (ret_addr - g_exe_base) : 0;

    if (ret_rva == 0x0087e9d7 && economy && g_offer_clear) {
        auto* econ = static_cast<uint8_t*>(economy);
        auto** comps = *reinterpret_cast<uint8_t***>(econ + 0x28);
        const uint64_t comp_cnt = *reinterpret_cast<uint64_t*>(econ + 0x30);
        uint64_t cleared_offers = 0;
        if (comps && comp_cnt > 0 && comp_cnt < 100000) {
            for (uint64_t i = 0; i < comp_cnt; ++i) {
                uint8_t* comp = comps[i];
                if (!comp) continue;
                uint8_t* offers_data = *reinterpret_cast<uint8_t**>(comp + 0x80);
                const uint64_t offers_cnt = *reinterpret_cast<uint64_t*>(comp + 0x88);
                if (offers_data && offers_cnt > 0) {
                    g_offer_clear(offers_data + offers_cnt * 8 - 8, offers_data - 8);
                    *reinterpret_cast<uint64_t*>(comp + 0x88) = 0;
                    cleared_offers += offers_cnt;
                }
            }
        }
        log_msg(SCS_LOG_TYPE_message,
                "EconomyResetGuard: BLOCKED false-positive reset from %s (ret=0x%llx); pruned %llu untaken Freight Market offers - active job & truck preserved!",
                econ_reset_caller_name(ret_rva), static_cast<unsigned long long>(ret_rva),
                static_cast<unsigned long long>(cleared_offers));
        return game_state ? static_cast<uint64_t>(*(static_cast<const uint8_t*>(game_state) + 0x1ac)) : 0;
    }

    if ((ret_rva == 0x0087cf33 || ret_rva == 0x0087f85e) && economy) {
        uint8_t modset_digest[32]{};
        uint8_t dummy_static[32]{};
        if (compute_active_modset_digest(modset_digest) &&
            load_static_map_hash_from_disk(modset_digest, dummy_static)) {
            log_msg(SCS_LOG_TYPE_message,
                    "EconomyResetGuard: BLOCKED false-positive reset from %s (ret=0x%llx) - active mods/DLCs/version unchanged, active job & truck preserved!",
                    econ_reset_caller_name(ret_rva), static_cast<unsigned long long>(ret_rva));
            return game_state ? static_cast<uint64_t>(*(static_cast<const uint8_t*>(game_state) + 0x1ac)) : 0;
        }
    }

    log_msg(SCS_LOG_TYPE_message,
            "EconomyResetGuard: ALLOWED economy reset from %s (ret=0x%llx)",
            econ_reset_caller_name(ret_rva), static_cast<unsigned long long>(ret_rva));
    mark_def_text_recheck();
    return g_hook_econ_reset.orig<fn_economy_reset_t>()(game_state, economy);
}

struct NavEdge16 {
    uint8_t* target_comp;
    uint16_t dist;
    uint16_t pad1;
    uint32_t pad2;
};
static_assert(sizeof(NavEdge16) == 16, "NavEdge16 size mismatch");

struct TargetEdgeSummary {
    uint16_t dist;
    uint16_t def_id;
    uint32_t edge_idx;
};

struct FastTargetCache {
    static constexpr uint32_t kMaxCargos = 2048;
    static constexpr uint32_t kWordsPerDef = kMaxCargos / 64;

    struct CompSlot {
        const void* comp;
        uint16_t    def_id;
        uint16_t    pad[3];
    };

    std::unordered_map<const void*, uint32_t> cargo_to_id;
    std::unordered_map<const void*, uint32_t> def_to_id;
    std::vector<const void*> def_in_ptr;
    std::vector<uint64_t>    def_in_cnt;
    std::vector<uint64_t>    def_cargo_bits;

    std::vector<CompSlot> comp_table;
    uint32_t comp_mask = 0;
    bool     has_comp_table = false;

    const void* last_src_comp = nullptr;
    const NavEdge16* last_edges_ptr = nullptr;
    uint64_t last_edges_cnt = 0;
    std::vector<TargetEdgeSummary> summaries;

    void clear() {
        cargo_to_id.clear();
        def_to_id.clear();
        def_in_ptr.clear();
        def_in_cnt.clear();
        def_cargo_bits.clear();
        comp_table.clear();
        comp_mask = 0;
        has_comp_table = false;
        last_src_comp = nullptr;
        last_edges_ptr = nullptr;
        last_edges_cnt = 0;
        summaries.clear();
    }

    static inline uint32_t hash_ptr(const void* p) noexcept {
        uint64_t x = reinterpret_cast<uintptr_t>(p) >> 4;
        x ^= x >> 33;
        x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33;
        return static_cast<uint32_t>(x);
    }

    uint32_t get_or_add_cargo(const void* cargo) {
        auto it = cargo_to_id.find(cargo);
        if (it != cargo_to_id.end()) return it->second;
        const uint32_t id = static_cast<uint32_t>(cargo_to_id.size());
        if (id >= kMaxCargos) return UINT32_MAX;
        cargo_to_id.emplace(cargo, id);
        return id;
    }

    uint32_t get_or_add_def(const uint8_t* def) {
        const void* in_ptr = *reinterpret_cast<const void* const*>(def + 0xc8);
        const uint64_t in_cnt = *reinterpret_cast<const uint64_t*>(def + 0xd0);
        auto it = def_to_id.find(def);
        uint32_t id = 0;
        if (it != def_to_id.end()) {
            id = it->second;
            if (def_in_ptr[id] == in_ptr && def_in_cnt[id] == in_cnt) {
                return id;
            }
            std::memset(&def_cargo_bits[static_cast<size_t>(id) * kWordsPerDef], 0, kWordsPerDef * sizeof(uint64_t));
        } else {
            id = static_cast<uint32_t>(def_to_id.size());
            if (id >= 65535u) return UINT32_MAX;
            def_to_id.emplace(def, id);
            def_in_ptr.push_back(in_ptr);
            def_in_cnt.push_back(in_cnt);
            def_cargo_bits.resize(static_cast<size_t>(id + 1) * kWordsPerDef, 0);
        }
        def_in_ptr[id] = in_ptr;
        def_in_cnt[id] = in_cnt;
        if (in_ptr && in_cnt > 0) {
            auto* arr = reinterpret_cast<const void* const*>(in_ptr);
            uint64_t* row = &def_cargo_bits[static_cast<size_t>(id) * kWordsPerDef];
            for (uint64_t k = 0; k < in_cnt; ++k) {
                const uint32_t cid = get_or_add_cargo(arr[k]);
                if (cid < kMaxCargos) {
                    row[cid >> 6] |= (1ULL << (cid & 63));
                }
            }
        }
        return id;
    }

    void preindex_economy(const void* econ_void) {
        clear();
        if (!econ_void) return;
        const auto* econ = static_cast<const uint8_t*>(econ_void);
        const auto* comps = *reinterpret_cast<const uint8_t* const* const*>(econ + 0x28);
        const uint64_t cnt = *reinterpret_cast<const uint64_t*>(econ + 0x30);
        if (!comps || cnt == 0 || cnt > 200000) return;

        uint32_t cap = 1024;
        while (cap < cnt * 2) cap <<= 1;
        comp_table.assign(cap, CompSlot{nullptr, 0, {0, 0, 0}});
        comp_mask = cap - 1;

        for (uint64_t i = 0; i < cnt; ++i) {
            const uint8_t* c = comps[i];
            if (!c || *reinterpret_cast<const int32_t*>(c + 8) >= 0) continue;
            if (*reinterpret_cast<const uint64_t*>(c + 0x10) == 0) continue;
            const uint8_t* def = *reinterpret_cast<const uint8_t* const*>(c + 0x68);
            if (!def || *reinterpret_cast<const int32_t*>(def + 8) >= 0) continue;
            const uint32_t did = get_or_add_def(def);
            if (did == UINT32_MAX) { clear(); return; }
            uint32_t slot = hash_ptr(c) & comp_mask;
            while (comp_table[slot].comp != nullptr) {
                slot = (slot + 1) & comp_mask;
            }
            comp_table[slot].comp = c;
            comp_table[slot].def_id = static_cast<uint16_t>(did);
        }
        has_comp_table = true;
    }

    bool prepare_source(const void* src_comp, const NavEdge16* edges, uint64_t edge_cnt) {
        if (src_comp == last_src_comp && edges == last_edges_ptr && edge_cnt == last_edges_cnt) {
            return true;
        }
        summaries.clear();
        summaries.reserve(static_cast<size_t>(edge_cnt));
        if (has_comp_table) {
            const CompSlot* tbl = comp_table.data();
            const uint32_t mask = comp_mask;
            for (uint64_t i = 0; i < edge_cnt; ++i) {
                const void* rbx = edges[i].target_comp;
                if (!rbx) continue;
                uint32_t slot = hash_ptr(rbx) & mask;
                for (;;) {
                    const void* k = tbl[slot].comp;
                    if (k == rbx) {
                        summaries.push_back(TargetEdgeSummary{edges[i].dist, tbl[slot].def_id, static_cast<uint32_t>(i)});
                        break;
                    }
                    if (!k) break;
                    slot = (slot + 1) & mask;
                }
            }
        } else {
            for (uint64_t i = 0; i < edge_cnt; ++i) {
                const uint8_t* rbx = edges[i].target_comp;
                if (!rbx || *reinterpret_cast<const int32_t*>(rbx + 8) >= 0) continue;
                if (*reinterpret_cast<const uint64_t*>(rbx + 0x10) == 0) continue;
                const uint8_t* def = *reinterpret_cast<const uint8_t* const*>(rbx + 0x68);
                if (!def || *reinterpret_cast<const int32_t*>(def + 8) >= 0) continue;
                const uint32_t did = get_or_add_def(def);
                if (did == UINT32_MAX) return false;
                summaries.push_back(TargetEdgeSummary{edges[i].dist, static_cast<uint16_t>(did), static_cast<uint32_t>(i)});
            }
        }
        last_src_comp = src_comp;
        last_edges_ptr = edges;
        last_edges_cnt = edge_cnt;
        return true;
    }
};

FastTargetCache g_fast_target_cache;
std::mutex g_fast_target_mutex;

thread_local bool     tl_in_mp_session_start = false;
thread_local double   tl_econ_4ab6d0_ms      = 0.0;
thread_local double   tl_collect_tgts_ms     = 0.0;
thread_local double   tl_collect_prep_ms     = 0.0;
thread_local uint32_t tl_collect_tgts_calls  = 0;

static inline int32_t float_gt_threshold_u16(float f) noexcept {
    if (f < 0.0f) return -1;
    if (f >= 65535.0f) return 65536;
    return static_cast<int32_t>(std::floor(f));
}

uint64_t detour_collect_valid_targets(void* src_comp, void* out_arr_void, void* unused_r8,
                                      void* skills, void* cargo, const uint64_t* req_tok,
                                      float pref_dist, void* extra_flt) {
    if (!src_comp || !out_arr_void || !cargo || !g_exe_base) {
        return g_hook_collect_tgts.orig<fn_collect_targets_t>()(
            src_comp, out_arr_void, unused_r8, skills, cargo, req_tok, pref_dist, extra_flt);
    }

    const bool timing = tl_in_mp_session_start;
    const double t0 = timing ? now_ms() : 0.0;

    auto* src = static_cast<const uint8_t*>(src_comp);
    const auto* edges = *reinterpret_cast<const NavEdge16* const*>(src + 0x20);
    const uint64_t edge_cnt = *reinterpret_cast<const uint64_t*>(src + 0x28);

    const auto fn_max_dist = reinterpret_cast<fn_skill_max_dist_t>(g_exe_base + RVA_SKILL_MAX_DIST);
    const float max_skill_dist = fn_max_dist(skills);
    if (!edges || edge_cnt == 0) {
        if (timing) { tl_collect_tgts_ms += (now_ms() - t0); ++tl_collect_tgts_calls; }
        return UINT64_MAX;
    }

    const float min_dist = *reinterpret_cast<const float*>(static_cast<const uint8_t*>(cargo) + 0x60);
    const float max_dist = *reinterpret_cast<const float*>(static_cast<const uint8_t*>(cargo) + 0x64);

    std::unique_lock<std::mutex> lock(g_fast_target_mutex);
    const double tp0 = timing ? now_ms() : 0.0;
    if (!g_fast_target_cache.prepare_source(src_comp, edges, edge_cnt)) {
        lock.unlock();
        return g_hook_collect_tgts.orig<fn_collect_targets_t>()(
            src_comp, out_arr_void, unused_r8, skills, cargo, req_tok, pref_dist, extra_flt);
    }
    if (timing) tl_collect_prep_ms += (now_ms() - tp0);

    const uint32_t cid = g_fast_target_cache.get_or_add_cargo(cargo);
    if (cid >= FastTargetCache::kMaxCargos) {
        lock.unlock();
        return g_hook_collect_tgts.orig<fn_collect_targets_t>()(
            src_comp, out_arr_void, unused_r8, skills, cargo, req_tok, pref_dist, extra_flt);
    }

    const uint32_t word_idx = cid >> 6;
    const uint64_t bit_mask = 1ULL << (cid & 63);
    const uint64_t* bits = g_fast_target_cache.def_cargo_bits.data();
    const TargetEdgeSummary* sums = g_fast_target_cache.summaries.data();
    const size_t n = g_fast_target_cache.summaries.size();

    size_t start = 0;
    if (min_dist > 0.0f) {
        const int32_t min_u16 = (min_dist > 65535.0f) ? 65536 : static_cast<int32_t>(std::ceil(min_dist));
        size_t lo = 0, hi = n;
        while (lo < hi) {
            const size_t mid = (lo + hi) >> 1;
            if (static_cast<int32_t>(sums[mid].dist) < min_u16) lo = mid + 1;
            else hi = mid;
        }
        start = lo;
    }

    const int32_t max_u16   = (max_dist > 0.0f) ? float_gt_threshold_u16(max_dist) : 65536;
    const int32_t skill_u16 = float_gt_threshold_u16(max_skill_dist);
    const int32_t pref_u16  = (pref_dist > 0.0f) ? float_gt_threshold_u16(pref_dist) : 65536;

    struct PrismPtrArray {
        void** vtbl;
        const NavEdge16** data;
        uint64_t size;
        uint64_t cap;
    };
    auto* out = static_cast<PrismPtrArray*>(out_arr_void);
    const uint64_t base_out_sz = out->size;

    thread_local std::vector<const NavEdge16*> tl_tmp_out;
    tl_tmp_out.clear();

    const auto fn_extra = extra_flt
        ? reinterpret_cast<fn_target_extra_flt_t>(g_exe_base + RVA_TARGET_EXTRA_FLT)
        : nullptr;

    uint64_t pref_idx = UINT64_MAX;
    if (!req_tok && !fn_extra) {
        for (size_t i = start; i < n; ++i) {
            const int32_t d = static_cast<int32_t>(sums[i].dist);
            if (d > max_u16) break;
            if (pref_idx == UINT64_MAX && d > pref_u16) {
                pref_idx = base_out_sz + tl_tmp_out.size();
            }
            if (d > skill_u16) break;
            if (bits[static_cast<size_t>(sums[i].def_id) * FastTargetCache::kWordsPerDef + word_idx] & bit_mask) {
                tl_tmp_out.push_back(&edges[sums[i].edge_idx]);
            }
        }
    } else {
        for (size_t i = start; i < n; ++i) {
            const int32_t d = static_cast<int32_t>(sums[i].dist);
            if (d > max_u16) break;
            if (pref_idx == UINT64_MAX && d > pref_u16) {
                pref_idx = base_out_sz + tl_tmp_out.size();
            }
            if (d > skill_u16) break;
            if ((bits[static_cast<size_t>(sums[i].def_id) * FastTargetCache::kWordsPerDef + word_idx] & bit_mask) == 0) {
                continue;
            }
            const NavEdge16* edge_ptr = &edges[sums[i].edge_idx];
            uint8_t* target_comp = edge_ptr->target_comp;
            if (req_tok && g_unit_get_token) {
                uint64_t tok = 0;
                g_unit_get_token(&tok, *reinterpret_cast<const uint32_t*>(target_comp + 0x0c), target_comp);
                if (tok != *req_tok) continue;
            }
            if (fn_extra && !fn_extra(extra_flt, src_comp, target_comp, 0)) continue;
            tl_tmp_out.push_back(edge_ptr);
        }
    }

    if (!tl_tmp_out.empty()) {
        const uint64_t new_sz = base_out_sz + tl_tmp_out.size();
        if (new_sz > out->cap) {
            using fn_reserve_t = uint8_t (*)(void* arr, uint64_t new_cap);
            if (!reinterpret_cast<fn_reserve_t>(out->vtbl[0x18 / 8])(out, new_sz)) {
                if (timing) { tl_collect_tgts_ms += (now_ms() - t0); ++tl_collect_tgts_calls; }
                return pref_idx;
            }
        }
        std::memcpy(out->data + base_out_sz, tl_tmp_out.data(), tl_tmp_out.size() * sizeof(const NavEdge16*));
        out->size = new_sz;
    }

    if (timing) {
        tl_collect_tgts_ms += (now_ms() - t0);
        ++tl_collect_tgts_calls;
    }
    return pref_idx;
}

void detour_econ_4ab6d0(void* econ) {
    const double t0 = now_ms();
    {
        std::lock_guard<std::mutex> lock(g_fast_target_mutex);
        g_fast_target_cache.preindex_economy(econ);
    }
    g_hook_econ_4ab6d0.orig<fn_econ_4ab6d0_t>()(econ);
    {
        std::lock_guard<std::mutex> lock(g_fast_target_mutex);
        g_fast_target_cache.clear();
    }
    if (tl_in_mp_session_start) {
        tl_econ_4ab6d0_ms += (now_ms() - t0);
    }
}

void detour_mp_session_started(void* mp_mgr) {
    tl_in_mp_session_start = true;
    tl_econ_4ab6d0_ms = 0.0;
    tl_collect_tgts_ms = 0.0;
    tl_collect_prep_ms = 0.0;
    tl_collect_tgts_calls = 0;
    const double t0 = now_ms();
    g_hook_mp_sess_start.orig<fn_mp_session_started_t>()(mp_mgr);
    const double total_ms = now_ms() - t0;
    tl_in_mp_session_start = false;
    log_msg(SCS_LOG_TYPE_message,
            "ConvoySessionStartDiag: total=%.1f ms (econ_4ab6d0=%.1f ms, collect_targets=%.1f ms [prep=%.1f ms, n=%u], rest=%.1f ms)",
            total_ms, tl_econ_4ab6d0_ms, tl_collect_tgts_ms, tl_collect_prep_ms, tl_collect_tgts_calls,
            total_ms - tl_econ_4ab6d0_ms);
}

}
