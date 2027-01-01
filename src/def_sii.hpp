#pragma once
#include "common.hpp"
#include "convoy_mp.hpp"

namespace ets2opt {
char g_cargo_cache_path[MAX_PATH]{};
char g_static_hash_cache_path[MAX_PATH]{};

static bool compute_active_modset_digest(uint8_t out_digest[32]) {
    if (!g_exe_base) return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    BCRYPT_HASH_HANDLE h = nullptr;
    if (BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    auto feed = [&](const void* p, size_t n) {
        if (n > 0) BCryptHashData(h, reinterpret_cast<PUCHAR>(const_cast<void*>(p)),
                                  static_cast<ULONG>(n), 0);
    };

    static constexpr char kTag[] = "ETS2OPT_MODSET_V7";
    feed(kTag, sizeof(kTag));

    const char* ver_str = *reinterpret_cast<const char* const*>(g_exe_base + RVA_VERSION_STR_PTR);
    if (ver_str) feed(ver_str, std::strlen(ver_str) + 1);

    wchar_t exe_wpath[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe_wpath, MAX_PATH) > 0) {
        std::wstring root(exe_wpath);
        for (int up = 0; up < 3; ++up) {
            size_t pos = root.find_last_of(L"\\/");
            if (pos == std::wstring::npos) { root.clear(); break; }
            root.resize(pos);
        }
        if (!root.empty()) {
            std::wstring pat = root + L"\\dlc_*.scs";
            WIN32_FIND_DATAW fd{};
            HANDLE hf = FindFirstFileExW(pat.c_str(), FindExInfoBasic, &fd,
                                         FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            struct DlcRec { std::wstring name; uint64_t sz; uint64_t mt; };
            std::vector<DlcRec> dlcs;
            if (hf != INVALID_HANDLE_VALUE) {
                do {
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                        uint64_t sz = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
                        uint64_t mt = (static_cast<uint64_t>(fd.ftLastWriteTime.dwHighDateTime) << 32) |
                                      fd.ftLastWriteTime.dwLowDateTime;
                        dlcs.push_back(DlcRec{fd.cFileName, sz, mt});
                    }
                } while (FindNextFileW(hf, &fd));
                FindClose(hf);
            }
            std::sort(dlcs.begin(), dlcs.end(), [](const DlcRec& a, const DlcRec& b) {
                return a.name < b.name;
            });
            const uint32_t dlc_cnt = static_cast<uint32_t>(dlcs.size());
            feed(&dlc_cnt, 4);
            for (const auto& d : dlcs) {
                feed(d.name.data(), d.name.size() * sizeof(wchar_t));
                feed(&d.sz, 8);
                feed(&d.mt, 8);
            }
        }
    }

    auto* game_ptr = *reinterpret_cast<uint8_t**>(g_exe_base + RVA_GLOBAL_GAME_PTR);
    auto* mod_mgr  = game_ptr ? *reinterpret_cast<uint8_t**>(game_ptr + 0x12d0) : nullptr;
    if (!mod_mgr) {
        BCryptDestroyHash(h);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    const uint64_t mod_cnt = *reinterpret_cast<uint64_t*>(mod_mgr + 0x130);
    auto** mod_arr         = *reinterpret_cast<uint8_t***>(mod_mgr + 0x128);
    feed(&mod_cnt, 8);

    for (uint64_t i = 0; i < mod_cnt; ++i) {
        uint8_t* entry = mod_arr ? mod_arr[i] : nullptr;
        if (!entry) continue;
        const auto* name_str = reinterpret_cast<const PrismString32*>(entry + 0x10);
        if (name_str->data) feed(name_str->data, std::strlen(name_str->data) + 1);

        std::string full_path;
        if (resolve_mod_full_path(name_str, full_path)) {
            feed(full_path.data(), full_path.size() + 1);
            std::wstring wpath;
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (utf8_to_wide(full_path, wpath) &&
                GetFileAttributesExW(wpath.c_str(), GetFileExInfoStandard, &fad)) {
                uint64_t sz = 0, mt = 0;
                if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    compute_dir_fingerprint(wpath, sz, mt);
                } else {
                    sz = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
                    mt = (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                         fad.ftLastWriteTime.dwLowDateTime;
                }
                feed(&sz, 8);
                feed(&mt, 8);
            }
        }
    }

    const bool ok = (BCryptFinishHash(h, out_digest, 32, 0) == 0);
    BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static bool load_static_map_hash_from_disk(const uint8_t modset_digest[32], uint8_t out_static_digest[32]) {
    if (!g_static_hash_cache_path[0]) return false;
    FILE* f = std::fopen(g_static_hash_cache_path, "rb");
    if (!f) return false;
    uint32_t magic = 0, ver = 0;
    uint8_t saved_modset[32]{}, saved_static[32]{};
    const bool ok = (std::fread(&magic, 4, 1, f) == 1 && magic == 0x484D5345U &&
                     std::fread(&ver, 4, 1, f) == 1 && ver == 1 &&
                     std::fread(saved_modset, 1, 32, f) == 32 &&
                     std::fread(saved_static, 1, 32, f) == 32 &&
                     std::memcmp(saved_modset, modset_digest, 32) == 0);
    std::fclose(f);
    if (ok) std::memcpy(out_static_digest, saved_static, 32);
    return ok;
}

static void save_static_map_hash_to_disk(const uint8_t modset_digest[32], const uint8_t static_digest[32]) {
    if (!g_static_hash_cache_path[0]) return;
    std::string tmp = std::string(g_static_hash_cache_path) + ".tmp";
    FILE* f = std::fopen(tmp.c_str(), "wb");
    if (!f) return;
    const uint32_t magic = 0x484D5345U;
    const uint32_t ver = 1;
    std::fwrite(&magic, 4, 1, f);
    std::fwrite(&ver, 4, 1, f);
    std::fwrite(modset_digest, 1, 32, f);
    std::fwrite(static_digest, 1, 32, f);
    std::fclose(f);
    MoveFileExA(tmp.c_str(), g_static_hash_cache_path, MOVEFILE_REPLACE_EXISTING);
}

struct UnitTokenKey {
    uint8_t len = 0;
    uint64_t tok[10]{};

    bool operator==(const UnitTokenKey& o) const noexcept {
        if (len != o.len) return false;
        return std::memcmp(tok, o.tok, len * sizeof(uint64_t)) == 0;
    }
};

struct UnitTokenKeyHash {
    size_t operator()(const UnitTokenKey& k) const noexcept {
        uint64_t h = 0xcbf29ce484222325ULL ^ k.len;
        for (uint8_t i = 0; i < k.len; ++i) {
            h ^= splitmix64(k.tok[i] + i * 0x9e3779b97f4a7c15ULL);
            h *= 0x100000001b3ULL;
        }
        return static_cast<size_t>(h);
    }
};

static bool extract_unit_tokens(const void* unit_ptr, UnitTokenKey& out) {
    if (!unit_ptr || !g_exe_base) return false;
    const uint32_t uid = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(unit_ptr) + 0x0c);
    if (uid == 0) return false;
    auto** table = reinterpret_cast<uint64_t**>(g_exe_base + RVA_UNIT_NAME_TABLE);
    const uint64_t* bucket = table[(uid >> 20) & 0x7ff];
    if (!bucket) return false;
    const uint8_t n = static_cast<uint8_t>(bucket[0x11]);
    if (n == 0 || n > 10) return false;
    const uint64_t* pool = reinterpret_cast<const uint64_t*>(bucket[0]);
    if (!pool) return false;
    const uint64_t* src = pool + static_cast<size_t>(uid & 0xffff) * n;
    out.len = n;
    std::memcpy(out.tok, src, n * sizeof(uint64_t));
    return true;
}

static void* lookup_unit_by_tokens(const UnitTokenKey& key) {
    if (key.len == 0 || key.len > 10 || !g_exe_base) return nullptr;
    PrismArray<uint64_t> arr{};
    arr.vtable = nullptr;
    arr.data = const_cast<uint64_t*>(key.tok);
    arr.size = key.len;
    arr.capacity = 10;
    PrismArray<uint64_t>* key_ptr = &arr;

    auto** tables = reinterpret_cast<uint8_t**>(
        g_exe_base + RVA_UNIT_REG_TABLES + static_cast<size_t>(key.len) * 0x660);
    using fn_tbl_find_t = void** (*)(void* tbl, void* key_ptr_ptr);
    for (size_t i = 0; i < 0xcc; ++i) {
        uint8_t* entry = tables[i];
        if (!entry) continue;
        void* sub = entry + 8;
        void** vtbl = *reinterpret_cast<void***>(sub);
        if (!vtbl || !vtbl[0x40 / 8]) continue;
        void** res = reinterpret_cast<fn_tbl_find_t>(vtbl[0x40 / 8])(sub, &key_ptr);
        if (res && *res) return *res;
    }
    return nullptr;
}

static bool try_replay_cargo_assign_cache(PrismArray<void*>* companies, const uint8_t modset_digest[32]) {
    if (!g_cargo_cache_path[0] || !companies || !companies->data || companies->size == 0 || !g_company_finalize) {
        return false;
    }

    FILE* f = std::fopen(g_cargo_cache_path, "rb");
    if (!f) return false;

    uint32_t magic = 0, ver = 0, comp_cnt = 0, unique_cargos = 0;
    uint8_t saved_digest[32]{};
    if (std::fread(&magic, 4, 1, f) != 1 || magic != 0x41433245U ||
        std::fread(&ver, 4, 1, f) != 1 || ver != 1 ||
        std::fread(saved_digest, 1, 32, f) != 32 ||
        std::memcmp(saved_digest, modset_digest, 32) != 0 ||
        std::fread(&unique_cargos, 4, 1, f) != 1 || unique_cargos > 100000 ||
        std::fread(&comp_cnt, 4, 1, f) != 1 || comp_cnt != companies->size) {
        std::fclose(f);
        return false;
    }

    std::vector<void*> cargo_ptrs(unique_cargos, nullptr);
    for (uint32_t i = 0; i < unique_cargos; ++i) {
        UnitTokenKey k{};
        if (std::fread(&k.len, 1, 1, f) != 1 || k.len == 0 || k.len > 10 ||
            std::fread(k.tok, sizeof(uint64_t), k.len, f) != k.len) {
            std::fclose(f);
            return false;
        }
        cargo_ptrs[i] = lookup_unit_by_tokens(k);
    }

    struct CachedComp {
        std::vector<uint32_t> out_ids;
        std::vector<uint32_t> in_ids;
    };
    std::unordered_map<UnitTokenKey, CachedComp, UnitTokenKeyHash> comp_map;
    comp_map.reserve(comp_cnt * 2);

    for (uint32_t i = 0; i < comp_cnt; ++i) {
        UnitTokenKey ck{};
        uint32_t n_out = 0, n_in = 0;
        if (std::fread(&ck.len, 1, 1, f) != 1 || ck.len == 0 || ck.len > 10 ||
            std::fread(ck.tok, sizeof(uint64_t), ck.len, f) != ck.len ||
            std::fread(&n_out, 4, 1, f) != 1 || n_out > 100000 ||
            std::fread(&n_in, 4, 1, f) != 1 || n_in > 100000) {
            std::fclose(f);
            return false;
        }
        CachedComp cc;
        cc.out_ids.resize(n_out);
        cc.in_ids.resize(n_in);
        if ((n_out > 0 && std::fread(cc.out_ids.data(), 4, n_out, f) != n_out) ||
            (n_in  > 0 && std::fread(cc.in_ids.data(),  4, n_in,  f) != n_in)) {
            std::fclose(f);
            return false;
        }
        comp_map[ck] = std::move(cc);
    }
    std::fclose(f);

    std::vector<const CachedComp*> matched(companies->size, nullptr);
    for (uint64_t i = 0; i < companies->size; ++i) {
        UnitTokenKey ck{};
        if (!extract_unit_tokens(companies->data[i], ck)) return false;
        auto it = comp_map.find(ck);
        if (it == comp_map.end()) return false;
        matched[i] = &it->second;
    }

    auto fill_array = [&](PrismArray<void*>* arr, const std::vector<uint32_t>& ids) -> bool {
        if (ids.empty()) return true;
        const uint64_t needed = arr->size + ids.size();
        if (arr->capacity < needed) {
            if (!arr->vtable || !arr->vtable->reserve || !arr->vtable->reserve(arr, needed)) {
                return false;
            }
        }
        uint64_t w = arr->size;
        for (uint32_t cid : ids) {
            if (cid >= cargo_ptrs.size()) continue;
            void* cargo = cargo_ptrs[cid];
            if (!cargo) continue;
            if (*reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(cargo) + 0xce) == 0) continue;
            auto* rc = reinterpret_cast<volatile LONG*>(static_cast<uint8_t*>(cargo) + 8);
            if (InterlockedIncrement(rc) < 0) {
                arr->data[w++] = cargo;
            } else {
                InterlockedDecrement(rc);
            }
        }
        arr->size = w;
        return true;
    };

    uint64_t total_assigned = 0;
    for (uint64_t i = 0; i < companies->size; ++i) {
        auto* comp = static_cast<uint8_t*>(companies->data[i]);
        auto* out_arr = reinterpret_cast<PrismArray<void*>*>(comp + 0x98);
        auto* in_arr  = reinterpret_cast<PrismArray<void*>*>(comp + 0xc0);
        if (!fill_array(out_arr, matched[i]->out_ids) ||
            !fill_array(in_arr,  matched[i]->in_ids)) {
            return false;
        }
        total_assigned += out_arr->size + in_arr->size;
    }

    for (uint64_t i = 0; i < companies->size; ++i) {
        g_company_finalize(companies->data[i]);
    }

    log_msg(SCS_LOG_TYPE_message,
            "CompanyCargoAssignCache: HIT (%llu companies, %u unique cargos, %llu assignments)",
            static_cast<unsigned long long>(companies->size), unique_cargos,
            static_cast<unsigned long long>(total_assigned));
    return true;
}

static void save_cargo_assign_cache(PrismArray<void*>* companies, const uint8_t modset_digest[32]) {
    if (!g_cargo_cache_path[0] || !companies || !companies->data || companies->size == 0) return;

    std::unordered_map<UnitTokenKey, uint32_t, UnitTokenKeyHash> cargo_id_map;
    std::vector<UnitTokenKey> unique_cargos;
    auto intern_cargo = [&](const void* cargo) -> int32_t {
        UnitTokenKey k{};
        if (!extract_unit_tokens(cargo, k)) return -1;
        auto it = cargo_id_map.find(k);
        if (it != cargo_id_map.end()) return static_cast<int32_t>(it->second);
        uint32_t id = static_cast<uint32_t>(unique_cargos.size());
        unique_cargos.push_back(k);
        cargo_id_map[k] = id;
        return static_cast<int32_t>(id);
    };

    struct SavedComp {
        UnitTokenKey ck;
        std::vector<uint32_t> out_ids;
        std::vector<uint32_t> in_ids;
    };
    std::vector<SavedComp> saved;
    saved.reserve(static_cast<size_t>(companies->size));

    for (uint64_t i = 0; i < companies->size; ++i) {
        auto* comp = static_cast<uint8_t*>(companies->data[i]);
        SavedComp sc{};
        if (!extract_unit_tokens(comp, sc.ck)) return;
        auto* out_arr = reinterpret_cast<PrismArray<void*>*>(comp + 0x98);
        auto* in_arr  = reinterpret_cast<PrismArray<void*>*>(comp + 0xc0);
        sc.out_ids.reserve(static_cast<size_t>(out_arr->size));
        for (uint64_t j = 0; j < out_arr->size; ++j) {
            int32_t id = intern_cargo(out_arr->data[j]);
            if (id >= 0) sc.out_ids.push_back(static_cast<uint32_t>(id));
        }
        sc.in_ids.reserve(static_cast<size_t>(in_arr->size));
        for (uint64_t j = 0; j < in_arr->size; ++j) {
            int32_t id = intern_cargo(in_arr->data[j]);
            if (id >= 0) sc.in_ids.push_back(static_cast<uint32_t>(id));
        }
        saved.push_back(std::move(sc));
    }

    std::string tmp = std::string(g_cargo_cache_path) + ".tmp";
    FILE* f = std::fopen(tmp.c_str(), "wb");
    if (!f) return;

    const uint32_t magic = 0x41433245U;
    const uint32_t ver = 1;
    const uint32_t ucnt = static_cast<uint32_t>(unique_cargos.size());
    const uint32_t ccnt = static_cast<uint32_t>(saved.size());
    std::fwrite(&magic, 4, 1, f);
    std::fwrite(&ver, 4, 1, f);
    std::fwrite(modset_digest, 1, 32, f);
    std::fwrite(&ucnt, 4, 1, f);
    std::fwrite(&ccnt, 4, 1, f);
    for (const auto& k : unique_cargos) {
        std::fwrite(&k.len, 1, 1, f);
        std::fwrite(k.tok, sizeof(uint64_t), k.len, f);
    }
    for (const auto& sc : saved) {
        std::fwrite(&sc.ck.len, 1, 1, f);
        std::fwrite(sc.ck.tok, sizeof(uint64_t), sc.ck.len, f);
        const uint32_t n_out = static_cast<uint32_t>(sc.out_ids.size());
        const uint32_t n_in  = static_cast<uint32_t>(sc.in_ids.size());
        std::fwrite(&n_out, 4, 1, f);
        std::fwrite(&n_in,  4, 1, f);
        if (n_out > 0) std::fwrite(sc.out_ids.data(), 4, n_out, f);
        if (n_in  > 0) std::fwrite(sc.in_ids.data(),  4, n_in,  f);
    }
    std::fclose(f);
    MoveFileExA(tmp.c_str(), g_cargo_cache_path, MOVEFILE_REPLACE_EXISTING);
    log_msg(SCS_LOG_TYPE_message,
            "CompanyCargoAssignCache: saved %u companies (%u unique cargos) to disk",
            ccnt, ucnt);
}

void detour_cargo_assign(void* companies_ptr) {
    {
        std::lock_guard<std::mutex> lock(g_static_hash_mutex);
        g_static_map_hash.valid = false;
    }
    {
        std::lock_guard<std::mutex> lock(g_modhash_sync_mutex);
        g_modhash_sync_attempted.clear();
    }

    const double t0 = now_ms();
    auto* companies = static_cast<PrismArray<void*>*>(companies_ptr);
    uint8_t modset_digest[32]{};
    const bool have_modset = compute_active_modset_digest(modset_digest);

    if (have_modset && try_replay_cargo_assign_cache(companies, modset_digest)) {
        log_msg(SCS_LOG_TYPE_message, "CompanyCargoAssignment: %.1f ms (DISK CACHE HIT)", now_ms() - t0);
        return;
    }

    g_hook_cargo.orig<fn_cargo_assign_t>()(companies_ptr);
    const double dt = now_ms() - t0;
    if (have_modset) {
        save_cargo_assign_cache(companies, modset_digest);
    }
    log_msg(SCS_LOG_TYPE_message, "CompanyCargoAssignment: %.1f ms (cold build)", dt);
}

std::atomic<uint64_t> g_unit_lookup_total{0};
std::atomic<uint64_t> g_unit_lookup_mru_hits{0};
std::atomic<uint64_t> g_unit_lookup_scan_hits{0};
std::atomic<uint64_t> g_unit_lookup_not_found{0};

void* detour_unit_lookup(void* name_str) {
    if (!name_str || !g_exe_base || !g_unit_tokenize) {
        return g_hook_unit_lookup.orig<fn_unit_lookup_t>()(name_str);
    }

    struct UnitTokenArr {
        void*    vtable;
        uint64_t* data;
        uint64_t len;
        uint64_t cap;
        uint64_t buf[10];
    };

    UnitTokenArr arr{};
    arr.vtable = reinterpret_cast<void*>(g_exe_base + RVA_UNIT_TOKEN_VT);
    arr.data   = arr.buf;
    arr.len    = 0;
    arr.cap    = 10;

    if (!g_unit_tokenize(&arr, name_str)) {
        return nullptr;
    }

    auto* cs       = reinterpret_cast<CRITICAL_SECTION*>(g_exe_base + RVA_UNIT_RW_CS);
    auto* readers  = reinterpret_cast<int32_t*>(g_exe_base + RVA_UNIT_RW_READERS);
    auto* wait_rd  = reinterpret_cast<int32_t*>(g_exe_base + RVA_UNIT_RW_WAIT_RD);
    auto* writers  = reinterpret_cast<int32_t*>(g_exe_base + RVA_UNIT_RW_WRITERS);
    auto* rd_evt   = reinterpret_cast<HANDLE*>(g_exe_base + RVA_UNIT_RW_RD_EVT);
    auto* wr_evt   = reinterpret_cast<HANDLE*>(g_exe_base + RVA_UNIT_RW_WR_EVT);
    auto* wr_flag  = reinterpret_cast<uint8_t*>(g_exe_base + RVA_UNIT_RW_WR_FLAG);

    const bool lock_free_read =
        g_in_parallel_sector_parse.load(std::memory_order_relaxed) &&
        (*writers == 0) && (*wr_flag == 0);

    if (!lock_free_read) {
        EnterCriticalSection(cs);
        if (*readers == 0) {
            if (*writers != 0) {
                do {
                    *wait_rd += 1;
                    LeaveCriticalSection(cs);
                    WaitForSingleObject(*rd_evt, INFINITE);
                    EnterCriticalSection(cs);
                    *wait_rd -= 1;
                } while (*writers != 0);
                if (*writers == 0 && *wait_rd != 0) {
                    SetEvent(*rd_evt);
                }
            } else if (*wait_rd != 0) {
                SetEvent(*rd_evt);
            }
        } else if (*writers == 0 && *wait_rd != 0) {
            SetEvent(*rd_evt);
        }
        *readers += 1;
        LeaveCriticalSection(cs);
    }

    void* result = nullptr;
    void* key_ptr = &arr;
    auto* row = reinterpret_cast<uint8_t**>(g_exe_base + RVA_UNIT_REG_TABLES + arr.len * 0x660);
    using fn_tbl_find_t = void** (*)(void* tbl, void** key_pp);

    constexpr int kMruSlots = 8;
    thread_local uint32_t tl_mru[11][kMruSlots];
    thread_local bool tl_mru_init = false;
    if (!tl_mru_init) {
        for (int r = 0; r < 11; ++r)
            for (int c = 0; c < kMruSlots; ++c) tl_mru[r][c] = 0xFFFFFFFFu;
        tl_mru_init = true;
    }

    g_unit_lookup_total.fetch_add(1, std::memory_order_relaxed);

    if (arr.len < 11) {
        uint32_t* mru = tl_mru[arr.len];
        for (int m = 0; m < kMruSlots; ++m) {
            const uint32_t slot = mru[m];
            if (slot >= 0xcc || row[slot] == nullptr) continue;
            uint8_t* tbl = row[slot];
            void** vtbl = *reinterpret_cast<void***>(tbl + 8);
            void** found = reinterpret_cast<fn_tbl_find_t>(vtbl[0x40 / 8])(tbl + 8, &key_ptr);
            if (found) {
                result = *found;
                g_unit_lookup_mru_hits.fetch_add(1, std::memory_order_relaxed);
                if (m > 0) {
                    for (int k = m; k > 0; --k) mru[k] = mru[k - 1];
                    mru[0] = slot;
                }
                break;
            }
        }
    }

    if (!result) {
        for (uint32_t i = 0; i < 0xcc; ++i) {
            if (arr.len < 11) {
                const uint32_t* mru = tl_mru[arr.len];
                bool seen = false;
                for (int m = 0; m < kMruSlots; ++m) {
                    if (mru[m] == i) { seen = true; break; }
                }
                if (seen) continue;
            }
            uint8_t* tbl = row[i];
            if (!tbl) continue;
            void** vtbl = *reinterpret_cast<void***>(tbl + 8);
            void** found = reinterpret_cast<fn_tbl_find_t>(vtbl[0x40 / 8])(tbl + 8, &key_ptr);
            if (found) {
                result = *found;
                g_unit_lookup_scan_hits.fetch_add(1, std::memory_order_relaxed);
                if (arr.len < 11) {
                    uint32_t* mru = tl_mru[arr.len];
                    for (int k = kMruSlots - 1; k > 0; --k) mru[k] = mru[k - 1];
                    mru[0] = i;
                }
                break;
            }
        }
        if (!result) {
            g_unit_lookup_not_found.fetch_add(1, std::memory_order_relaxed);
        }
    }

    if (!lock_free_read) {
        EnterCriticalSection(cs);
        if (*wr_flag == 0) {
            *readers -= 1;
        } else {
            *wr_flag = 0;
            LeaveCriticalSection(cs);
        }
        if (*readers == 0) {
            if (*writers != 0) {
                SetEvent(*wr_evt);
            } else if (*wait_rd != 0) {
                SetEvent(*rd_evt);
            }
        }
        LeaveCriticalSection(cs);
    }
    return result;
}

struct AttrHashSlot {
    uint64_t    hash = 0;
    const char* name = nullptr;
    uintptr_t   attr = 0;
};

struct AttrHashTable {
    std::vector<AttrHashSlot> slots;
    size_t mask = 0;
};

static SRWLOCK g_attr_tbl_lock = SRWLOCK_INIT;
static std::unordered_map<uintptr_t, std::unique_ptr<AttrHashTable>> g_attr_tables;
static std::atomic<uint64_t> g_attr_cache_epoch{1};
static std::atomic<uint64_t> g_attr_lookup_calls{0};

static inline uint64_t fnv1a64_cstr_nz(const char* s) noexcept {
    uint64_t h = 14695981039346656037ULL;
    const auto* p = reinterpret_cast<const unsigned char*>(s);
    while (*p) {
        h ^= static_cast<uint64_t>(*p++);
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

static const AttrHashTable* get_or_build_attr_table(uintptr_t class_desc) {
    AcquireSRWLockShared(&g_attr_tbl_lock);
    auto it = g_attr_tables.find(class_desc);
    if (it != g_attr_tables.end()) {
        const AttrHashTable* res = it->second.get();
        ReleaseSRWLockShared(&g_attr_tbl_lock);
        return res;
    }
    ReleaseSRWLockShared(&g_attr_tbl_lock);

    struct RawAttr { uint64_t h; const char* name; uintptr_t ptr; };
    std::vector<RawAttr> raw;
    raw.reserve(64);
    uintptr_t cur_cls = class_desc;
    int depth = 0;
    while (cur_cls && depth < 64) {
        const uintptr_t attrs = *reinterpret_cast<const uintptr_t*>(cur_cls + 0x20);
        if (attrs) {
            uintptr_t a = attrs;
            while (*reinterpret_cast<const int32_t*>(a + 0x10) != 0) {
                const char* aname = *reinterpret_cast<const char* const*>(a + 0x20);
                if (aname) {
                    raw.push_back(RawAttr{fnv1a64_cstr_nz(aname), aname, a});
                }
                a += 0x28;
            }
        }
        cur_cls = *reinterpret_cast<const uintptr_t*>(cur_cls + 0x18);
        ++depth;
    }

    size_t cap = 16;
    while (cap < raw.size() * 2 + 4) cap <<= 1;

    auto tbl = std::make_unique<AttrHashTable>();
    tbl->slots.resize(cap);
    tbl->mask = cap - 1;
    for (const auto& r : raw) {
        size_t idx = static_cast<size_t>(r.h) & tbl->mask;
        while (tbl->slots[idx].hash != 0) {
            if (tbl->slots[idx].hash == r.h && std::strcmp(tbl->slots[idx].name, r.name) == 0) {
                goto already_present;
            }
            idx = (idx + 1) & tbl->mask;
        }
        tbl->slots[idx] = AttrHashSlot{r.h, r.name, r.ptr};
    already_present:;
    }

    AcquireSRWLockExclusive(&g_attr_tbl_lock);
    auto [ins_it, inserted] = g_attr_tables.emplace(class_desc, std::move(tbl));
    const AttrHashTable* res = ins_it->second.get();
    ReleaseSRWLockExclusive(&g_attr_tbl_lock);
    return res;
}

struct TlsAttrCacheSlot {
    uintptr_t            class_desc = 0;
    const AttrHashTable* tbl        = nullptr;
};
thread_local TlsAttrCacheSlot g_tls_attr_cache[64]{};
thread_local uint64_t         g_tls_attr_epoch = 0;
thread_local uint32_t         g_tls_attr_call_batch = 0;

uintptr_t detour_find_attr_by_name(uintptr_t class_desc, const char** attr_name_ptr) {
    if (!class_desc || !attr_name_ptr || !*attr_name_ptr) return 0;
    if ((++g_tls_attr_call_batch & 4095u) == 0u) {
        g_attr_lookup_calls.fetch_add(4096, std::memory_order_relaxed);
    }

    const uint64_t cur_epoch = g_attr_cache_epoch.load(std::memory_order_relaxed);
    if (g_tls_attr_epoch != cur_epoch) {
        std::memset(g_tls_attr_cache, 0, sizeof(g_tls_attr_cache));
        g_tls_attr_epoch = cur_epoch;
    }

    const size_t tslot = ((class_desc >> 4) ^ (class_desc >> 11)) & 63;
    const AttrHashTable* tbl = nullptr;
    if (g_tls_attr_cache[tslot].class_desc == class_desc) {
        tbl = g_tls_attr_cache[tslot].tbl;
    } else {
        tbl = get_or_build_attr_table(class_desc);
        g_tls_attr_cache[tslot].class_desc = class_desc;
        g_tls_attr_cache[tslot].tbl        = tbl;
    }

    const char* name = *attr_name_ptr;
    const uint64_t h = fnv1a64_cstr_nz(name);
    size_t idx = static_cast<size_t>(h) & tbl->mask;
    const AttrHashSlot* slots = tbl->slots.data();
    const size_t mask = tbl->mask;
    while (true) {
        const AttrHashSlot& s = slots[idx];
        if (s.hash == 0) return 0;
        if (s.hash == h && std::strcmp(s.name, name) == 0) return s.attr;
        idx = (idx + 1) & mask;
    }
}

struct DefTextSlice {
    uint64_t off = 0;
    uint32_t len = 0;
};

char g_def_text_cache_path[MAX_PATH]{};
static std::mutex g_def_text_mutex;
static std::unordered_map<std::string, DefTextSlice> g_def_text_map;
static std::vector<char> g_def_text_blob;
static uint8_t  g_def_text_digest[32]{};
static bool     g_def_text_has_digest = false;
static bool     g_def_text_dirty = false;
static uint64_t g_def_text_last_mod_cnt = ~0ULL;
static std::atomic<bool> g_def_text_need_recheck{true};

static fn_prism_str_dtor_t g_prism_str_dtor = nullptr;
static fn_yy_scan_buffer_t g_yy_scan_buffer = nullptr;
static fn_sii_inc_ctor_t   g_sii_inc_ctor   = nullptr;
static fn_sii_inc_push_t   g_sii_inc_push   = nullptr;
static fn_op_new_t         g_op_new         = nullptr;
static fn_op_new_t         g_op_new_arr     = nullptr;
static fn_op_delete_t      g_op_delete      = nullptr;

static std::atomic<uint64_t> g_sii_read_hits{0};
static std::atomic<uint64_t> g_sii_read_misses{0};
static std::atomic<uint64_t> g_sii_read_hit_bytes{0};
static std::atomic<uint64_t> g_sii_read_miss_bytes{0};
static std::atomic<uint64_t> g_sii_read_hit_us{0};
static std::atomic<uint64_t> g_sii_read_miss_us{0};

static std::atomic<uint64_t> g_sii_inc_hits{0};
static std::atomic<uint64_t> g_sii_inc_misses{0};
static std::atomic<uint64_t> g_sii_inc_hit_bytes{0};
static std::atomic<uint64_t> g_sii_inc_miss_bytes{0};
static std::atomic<uint64_t> g_sii_inc_hit_us{0};
static std::atomic<uint64_t> g_sii_inc_miss_us{0};

static std::atomic<uint64_t> g_sii_fixup_calls{0};
static std::atomic<uint64_t> g_sii_fixup_us{0};
static std::atomic<uint64_t> g_sii_fixup_links_us{0};

static std::atomic<uint64_t> g_sii_lex_fast_hits{0};
static std::atomic<uint64_t> g_sii_lex_fallbacks{0};
thread_local uint32_t g_tls_lex_fast_batch = 0;
thread_local uint32_t g_tls_lex_fall_batch = 0;

static inline bool is_sii_ident_start(uint8_t c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static inline bool is_sii_ident_char(uint8_t c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}
static inline bool is_sii_unitname_char(uint8_t c) noexcept {
    return is_sii_ident_char(c) || c == '.';
}
static inline bool is_sii_ws(uint8_t c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}
static inline bool is_sii_val_delim(uint8_t c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '}';
}

static inline bool parse_simple_float(const uint8_t*& p, float& out_val) noexcept {
    const uint8_t* s = p;
    bool neg = false;
    if (*s == '-') { neg = true; ++s; }
    if (*s < '0' || *s > '9') return false;
    uint64_t ip = 0;
    int idig = 0;
    while (*s >= '0' && *s <= '9') {
        if (++idig > 9) return false;
        ip = ip * 10 + static_cast<uint64_t>(*s - '0');
        ++s;
    }
    double val = static_cast<double>(ip);
    if (*s == '.') {
        ++s;
        uint64_t fp = 0;
        int fdig = 0;
        while (*s >= '0' && *s <= '9') {
            if (++fdig > 7) return false;
            fp = fp * 10 + static_cast<uint64_t>(*s - '0');
            ++s;
        }
        static constexpr double kInvPow10[8] = {
            1.0, 1e-1, 1e-2, 1e-3, 1e-4, 1e-5, 1e-6, 1e-7
        };
        if (fdig > 0) val += static_cast<double>(fp) * kInvPow10[fdig];
    }
    if (*s == 'e' || *s == 'E' || *s == '.') return false;
    out_val = static_cast<float>(neg ? -val : val);
    p = s;
    return true;
}

static inline bool lex_write_str58(uintptr_t* lex, const uint8_t* src, size_t len) noexcept {
    auto* s = reinterpret_cast<PrismString32*>(reinterpret_cast<uintptr_t>(lex) + 0x58);
    const char* empty_str = reinterpret_cast<const char*>(g_exe_base + RVA_EMPTY_STR);
    if (s->data && s->data != empty_str && len < s->cap) {
        if (len > 0) std::memcpy(s->data, src, len);
        s->data[len] = '\0';
        s->len = static_cast<uint32_t>(len);
        return true;
    }
    if (!g_string_insert) return false;
    const char* sp = reinterpret_cast<const char*>(src);
    return g_string_insert(reinterpret_cast<PrismString*>(s), &sp, 0, 0, len) != 0;
}

static inline void lex_clear_str58(uintptr_t* lex) noexcept {
    auto* s = reinterpret_cast<PrismString32*>(reinterpret_cast<uintptr_t>(lex) + 0x58);
    const char* empty_str = reinterpret_cast<const char*>(g_exe_base + RVA_EMPTY_STR);
    if (s->data && s->data != empty_str) {
        s->data[0] = '\0';
        s->len = 0;
    }
}

uint64_t detour_sii_lexer(uintptr_t* lex) {
    if (!lex || !lex[0] || !g_exe_base) {
        return g_hook_sii_lexer.orig<fn_sii_lexer_t>()(lex);
    }

    auto* yy_init    = reinterpret_cast<int32_t*>(g_exe_base + RVA_YY_INIT);
    auto* yy_start   = reinterpret_cast<int32_t*>(g_exe_base + RVA_YY_START);
    auto* yy_c_buf_p = reinterpret_cast<uint8_t**>(g_exe_base + RVA_YY_C_BUF_P);
    auto* yy_hold    = reinterpret_cast<uint8_t*>(g_exe_base + RVA_YY_HOLD_CHAR);
    auto* yy_buf_stk = reinterpret_cast<void***>(g_exe_base + RVA_YY_BUF_STACK);
    auto* yy_buf_top = reinterpret_cast<size_t*>(g_exe_base + RVA_YY_BUF_STACK_TOP);

    if (*yy_init == 0 || !*yy_c_buf_p || !*yy_buf_stk) {
        return g_hook_sii_lexer.orig<fn_sii_lexer_t>()(lex);
    }

    const int32_t mode = *yy_start;
    uint8_t* const p_orig = *yy_c_buf_p;
    const uint8_t hold_orig = *yy_hold;
    *p_orig = hold_orig;

    uint8_t* p = p_orig;
    int32_t newlines = 0;
    while (is_sii_ws(*p)) {
        if (*p == '\n') ++newlines;
        ++p;
    }

    uint8_t* tok_start = p;
    uint8_t* tok_end = nullptr;
    bool matched = false;

    const uint8_t c0 = *p;
    if (c0 != '\0' && c0 != '#' && c0 != '/' && c0 != '@') {
        switch (mode) {
        case 0x37:
            if (c0 == ':') {
                tok_end = p + 1;
                matched = true;
            }
            break;
        case 0x31:
            if (c0 == '{') {
                tok_end = p + 1;
                matched = true;
            }
            break;
        case 0x0d:
            if (c0 == '}') {
                lex_clear_str58(lex);
                tok_end = p + 1;
                matched = true;
            } else if (is_sii_ident_start(c0)) {
                uint8_t* e = p + 1;
                while (is_sii_ident_char(*e)) ++e;
                if (*e != '\0' && (is_sii_ws(*e) || (*e == ':' && e[1] != ':') || *e == '[' || *e == '{')) {
                    if (lex_write_str58(lex, p, static_cast<size_t>(e - p))) {
                        tok_end = e;
                        matched = true;
                    }
                }
            }
            break;
        case 0x0f:
            if (c0 == '}') {
                lex_clear_str58(lex);
                tok_end = p + 1;
                matched = true;
            } else if (is_sii_ident_start(c0)) {
                uint8_t* e = p + 1;
                while (is_sii_ident_char(*e) || (e[0] == ':' && e[1] == ':')) {
                    e += (e[0] == ':') ? 2 : 1;
                }
                if (*e != '\0' && (is_sii_ws(*e) || (*e == ':' && e[1] != ':') || *e == '{')) {
                    if (lex_write_str58(lex, p, static_cast<size_t>(e - p))) {
                        tok_end = e;
                        matched = true;
                    }
                }
            }
            break;
        case 0x11:
            if (is_sii_unitname_char(c0)) {
                uint8_t* e = p + 1;
                while (is_sii_unitname_char(*e)) ++e;
                if (*e != '\0' && (is_sii_ws(*e) || *e == '{' || *e == ':')) {
                    if (lex_write_str58(lex, p, static_cast<size_t>(e - p))) {
                        tok_end = e;
                        matched = true;
                    }
                }
            }
            break;
        case 0x39:
            if (c0 == ':') {
                *reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(lex) + 0x108) = 0;
                *reinterpret_cast<int64_t*>(reinterpret_cast<uintptr_t>(lex) + 0x100) = -1;
                tok_end = p;
                matched = true;
            } else if (c0 == '[') {
                uint8_t* e = p + 1;
                while (*e == ' ' || *e == '\t') ++e;
                if (*e == ']') {
                    *reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(lex) + 0x108) = 1;
                    *reinterpret_cast<int64_t*>(reinterpret_cast<uintptr_t>(lex) + 0x100) = -1;
                    tok_end = e + 1;
                    matched = true;
                } else if (*e >= '0' && *e <= '9') {
                    uint64_t idx_val = 0;
                    int nd = 0;
                    while (*e >= '0' && *e <= '9') {
                        if (++nd > 10) { nd = -1; break; }
                        idx_val = idx_val * 10 + static_cast<uint64_t>(*e - '0');
                        ++e;
                    }
                    if (nd > 0) {
                        while (*e == ' ' || *e == '\t') ++e;
                        if (*e == ']') {
                            *reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(lex) + 0x108) = 1;
                            *reinterpret_cast<int64_t*>(reinterpret_cast<uintptr_t>(lex) + 0x100) = static_cast<int64_t>(idx_val);
                            tok_end = e + 1;
                            matched = true;
                        }
                    }
                }
            }
            break;
        case 0x13:
            if (c0 == '"') {
                uint8_t* e = p + 1;
                while (*e != '\0' && *e != '"' && *e != '\\' && *e != '\n' && *e != '\r') ++e;
                if (*e == '"') {
                    if (lex_write_str58(lex, p + 1, static_cast<size_t>(e - (p + 1)))) {
                        tok_end = e + 1;
                        matched = true;
                    }
                }
            } else if (is_sii_ident_start(c0)) {
                uint8_t* e = p + 1;
                while (is_sii_ident_char(*e)) ++e;
                if (is_sii_val_delim(*e)) {
                    if (lex_write_str58(lex, p, static_cast<size_t>(e - p))) {
                        tok_end = e;
                        matched = true;
                    }
                }
            }
            break;
        case 0x15:
            if (c0 == '-' || (c0 >= '0' && c0 <= '9')) {
                uint8_t* e = p;
                bool neg = false;
                if (*e == '-') { neg = true; ++e; }
                if (*e >= '0' && *e <= '9' && !(*e == '0' && (e[1] == 'x' || e[1] == 'X'))) {
                    uint64_t v = 0;
                    int nd = 0;
                    while (*e >= '0' && *e <= '9') {
                        if (++nd > 18) { nd = -1; break; }
                        v = v * 10 + static_cast<uint64_t>(*e - '0');
                        ++e;
                    }
                    if (nd > 0 && is_sii_val_delim(*e)) {
                        lex[0xf] = static_cast<uintptr_t>(neg ? -static_cast<int64_t>(v) : static_cast<int64_t>(v));
                        tok_end = e;
                        matched = true;
                    }
                }
            }
            break;
        case 0x17:
            if (c0 >= '0' && c0 <= '9' && !(c0 == '0' && (p[1] == 'x' || p[1] == 'X'))) {
                uint8_t* e = p;
                uint64_t v = 0;
                int nd = 0;
                while (*e >= '0' && *e <= '9') {
                    if (++nd > 18) { nd = -1; break; }
                    v = v * 10 + static_cast<uint64_t>(*e - '0');
                    ++e;
                }
                if (nd > 0 && is_sii_val_delim(*e)) {
                    lex[0x10] = static_cast<uintptr_t>(v);
                    tok_end = e;
                    matched = true;
                }
            }
            break;
        case 0x19:
            if (c0 == 't' && p[1] == 'r' && p[2] == 'u' && p[3] == 'e' && is_sii_val_delim(p[4])) {
                *reinterpret_cast<uint8_t*>(lex + 0x11) = 1;
                tok_end = p + 4;
                matched = true;
            } else if (c0 == 'f' && p[1] == 'a' && p[2] == 'l' && p[3] == 's' && p[4] == 'e' && is_sii_val_delim(p[5])) {
                *reinterpret_cast<uint8_t*>(lex + 0x11) = 0;
                tok_end = p + 5;
                matched = true;
            }
            break;
        case 0x1b:
            if (c0 == '-' || (c0 >= '0' && c0 <= '9')) {
                const uint8_t* e = p;
                float fv = 0.0f;
                if (parse_simple_float(e, fv) && is_sii_val_delim(*e)) {
                    *reinterpret_cast<float*>(reinterpret_cast<uintptr_t>(lex) + 0x8c) = fv;
                    tok_end = const_cast<uint8_t*>(e);
                    matched = true;
                }
            }
            break;
        case 0x1d:
            if (c0 == '(') {
                const uint8_t* e = p + 1;
                while (*e == ' ' || *e == '\t') ++e;
                float f0 = 0.0f, f1 = 0.0f;
                if (parse_simple_float(e, f0)) {
                    while (*e == ' ' || *e == '\t') ++e;
                    if (*e == ',') {
                        ++e;
                        while (*e == ' ' || *e == '\t') ++e;
                        if (parse_simple_float(e, f1)) {
                            while (*e == ' ' || *e == '\t') ++e;
                            if (*e == ')') {
                                auto* dst = reinterpret_cast<float*>(reinterpret_cast<uintptr_t>(lex) + 0x90);
                                dst[0] = f0;
                                dst[1] = f1;
                                tok_end = const_cast<uint8_t*>(e + 1);
                                matched = true;
                            }
                        }
                    }
                }
            }
            break;
        case 0x1f:
            if (c0 == '(') {
                const uint8_t* e = p + 1;
                while (*e == ' ' || *e == '\t') ++e;
                float f0 = 0.0f, f1 = 0.0f, f2 = 0.0f;
                if (parse_simple_float(e, f0)) {
                    while (*e == ' ' || *e == '\t') ++e;
                    if (*e == ',') {
                        ++e;
                        while (*e == ' ' || *e == '\t') ++e;
                        if (parse_simple_float(e, f1)) {
                            while (*e == ' ' || *e == '\t') ++e;
                            if (*e == ',') {
                                ++e;
                                while (*e == ' ' || *e == '\t') ++e;
                                if (parse_simple_float(e, f2)) {
                                    while (*e == ' ' || *e == '\t') ++e;
                                    if (*e == ')') {
                                        auto* dst = reinterpret_cast<float*>(reinterpret_cast<uintptr_t>(lex) + 0x98);
                                        dst[0] = f0;
                                        dst[1] = f1;
                                        dst[2] = f2;
                                        tok_end = const_cast<uint8_t*>(e + 1);
                                        matched = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            break;
        default:
            break;
        }
    }

    if (matched) {
        if (newlines > 0) {
            *reinterpret_cast<int32_t*>(lex[0] + 8) += newlines;
        }
        *reinterpret_cast<uint8_t**>(g_exe_base + RVA_YY_TEXT) = tok_start;
        *reinterpret_cast<int32_t*>(g_exe_base + RVA_YY_LENG)  = static_cast<int32_t>(tok_end - tok_start);
        *yy_hold    = *tok_end;
        *yy_c_buf_p = tok_end;
        *tok_end    = '\0';
        void* cur_buf = (*yy_buf_stk)[*yy_buf_top];
        if (cur_buf && tok_end > tok_start) {
            *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(cur_buf) + 0x28) = (tok_end[-1] == '\n') ? 1u : 0u;
        }
        if ((++g_tls_lex_fast_batch & 4095u) == 0u) {
            g_sii_lex_fast_hits.fetch_add(4096, std::memory_order_relaxed);
        }
        return 1;
    }

    *p_orig = '\0';
    if ((++g_tls_lex_fall_batch & 4095u) == 0u) {
        g_sii_lex_fallbacks.fetch_add(4096, std::memory_order_relaxed);
    }
    return g_hook_sii_lexer.orig<fn_sii_lexer_t>()(lex);
}

static void mark_def_text_recheck() {
    g_def_text_need_recheck.store(true, std::memory_order_release);
}

static bool try_load_def_text_disk_cache_locked(const uint8_t want_digest[32]) {
    if (!g_def_text_cache_path[0]) return false;
    const double t0 = now_ms();
    FILE* f = std::fopen(g_def_text_cache_path, "rb");
    if (!f) return false;

    char magic[8]{};
    uint8_t disk_digest[32]{};
    uint32_t entry_count = 0;
    uint64_t blob_size = 0;
    if (std::fread(magic, 1, 8, f) != 8 || std::memcmp(magic, "ETS2DTC1", 8) != 0 ||
        std::fread(disk_digest, 1, 32, f) != 32 ||
        std::memcmp(disk_digest, want_digest, 32) != 0 ||
        std::fread(&entry_count, 4, 1, f) != 1 || entry_count > 500000 ||
        std::fread(&blob_size, 8, 1, f) != 1 || blob_size > 512ULL * 1024ULL * 1024ULL) {
        std::fclose(f);
        return false;
    }

    std::unordered_map<std::string, DefTextSlice> tmp_map;
    tmp_map.reserve(entry_count + 1024);
    for (uint32_t i = 0; i < entry_count; ++i) {
        uint16_t plen = 0;
        uint32_t dlen = 0;
        uint64_t doff = 0;
        if (std::fread(&plen, 2, 1, f) != 1 || plen == 0 || plen > 2048 ||
            std::fread(&dlen, 4, 1, f) != 1 ||
            std::fread(&doff, 8, 1, f) != 1 || doff + dlen > blob_size) {
            std::fclose(f);
            return false;
        }
        std::string path(plen, '\0');
        if (std::fread(path.data(), 1, plen, f) != plen) {
            std::fclose(f);
            return false;
        }
        tmp_map.emplace(std::move(path), DefTextSlice{doff, dlen});
    }

    std::vector<char> tmp_blob(static_cast<size_t>(blob_size));
    if (blob_size > 0 && std::fread(tmp_blob.data(), 1, static_cast<size_t>(blob_size), f) != blob_size) {
        std::fclose(f);
        return false;
    }
    std::fclose(f);

    g_def_text_map  = std::move(tmp_map);
    g_def_text_blob = std::move(tmp_blob);
    log_msg(SCS_LOG_TYPE_message,
            "DefTextCache: DISK HIT - loaded %u /def/ files (%.1f MB) in %.1f ms",
            entry_count,
            static_cast<double>(blob_size) / (1024.0 * 1024.0),
            now_ms() - t0);
    return true;
}

static void save_def_text_disk_cache() {
    if (!g_def_text_cache_path[0]) return;
    std::lock_guard<std::mutex> lock(g_def_text_mutex);
    if (!g_def_text_has_digest || !g_def_text_dirty || g_def_text_map.size() < 500) return;

    const double t0 = now_ms();
    std::string tmp_path = std::string(g_def_text_cache_path) + ".tmp";
    FILE* f = std::fopen(tmp_path.c_str(), "wb");
    if (!f) return;

    static constexpr char kMagic[8] = {'E','T','S','2','D','T','C','1'};
    const uint32_t entry_count = static_cast<uint32_t>(g_def_text_map.size());
    const uint64_t blob_size   = static_cast<uint64_t>(g_def_text_blob.size());
    bool ok = (std::fwrite(kMagic, 1, 8, f) == 8) &&
              (std::fwrite(g_def_text_digest, 1, 32, f) == 32) &&
              (std::fwrite(&entry_count, 4, 1, f) == 1) &&
              (std::fwrite(&blob_size, 8, 1, f) == 1);
    for (const auto& kv : g_def_text_map) {
        if (!ok) break;
        const uint16_t plen = static_cast<uint16_t>(kv.first.size());
        const uint32_t dlen = kv.second.len;
        const uint64_t doff = kv.second.off;
        ok = (std::fwrite(&plen, 2, 1, f) == 1) &&
             (std::fwrite(&dlen, 4, 1, f) == 1) &&
             (std::fwrite(&doff, 8, 1, f) == 1) &&
             (std::fwrite(kv.first.data(), 1, plen, f) == plen);
    }
    if (ok && blob_size > 0) {
        ok = (std::fwrite(g_def_text_blob.data(), 1, static_cast<size_t>(blob_size), f) == blob_size);
    }
    std::fclose(f);
    if (ok) {
        MoveFileExA(tmp_path.c_str(), g_def_text_cache_path, MOVEFILE_REPLACE_EXISTING);
        g_def_text_dirty = false;
        log_msg(SCS_LOG_TYPE_message,
                "DefTextCache: saved %u /def/ files (%.1f MB) to disk in %.1f ms",
                entry_count,
                static_cast<double>(blob_size) / (1024.0 * 1024.0),
                now_ms() - t0);
    } else {
        DeleteFileA(tmp_path.c_str());
    }
}

static bool ensure_def_text_cache_synced_locked() {
    if (!g_exe_base) return false;
    auto* game_ptr = *reinterpret_cast<uint8_t**>(g_exe_base + RVA_GLOBAL_GAME_PTR);
    auto* mod_mgr  = game_ptr ? *reinterpret_cast<uint8_t**>(game_ptr + 0x12d0) : nullptr;
    if (!mod_mgr) return false;
    const uint64_t mod_cnt = *reinterpret_cast<uint64_t*>(mod_mgr + 0x130);

    if (!g_def_text_has_digest ||
        mod_cnt != g_def_text_last_mod_cnt ||
        g_def_text_need_recheck.exchange(false, std::memory_order_acquire)) {
        uint8_t digest[32]{};
        if (!compute_active_modset_digest(digest)) return false;
        g_def_text_last_mod_cnt = mod_cnt;
        if (!g_def_text_has_digest || std::memcmp(digest, g_def_text_digest, 32) != 0) {
            g_def_text_map.clear();
            g_def_text_blob.clear();
            g_def_text_dirty = false;
            std::memcpy(g_def_text_digest, digest, 32);
            g_def_text_has_digest = true;
            try_load_def_text_disk_cache_locked(digest);
        }
    }
    return g_def_text_has_digest;
}

static void def_text_store_locked(const std::string& path, const char* data, uint32_t len) {
    if (g_def_text_map.find(path) != g_def_text_map.end()) return;
    if (g_def_text_blob.size() + len > 256ULL * 1024ULL * 1024ULL) return;
    const uint64_t off = static_cast<uint64_t>(g_def_text_blob.size());
    if (len > 0) {
        g_def_text_blob.insert(g_def_text_blob.end(), data, data + len);
    }
    g_def_text_map.emplace(path, DefTextSlice{off, len});
    g_def_text_dirty = true;
}

static bool extract_ufs_def_path(void* ufs_file, std::string& out_path) {
    if (!ufs_file || !g_exe_base || !g_prism_str_dtor) return false;
    const int32_t mount_type = *reinterpret_cast<const int32_t*>(reinterpret_cast<uintptr_t>(ufs_file) + 0x30);
    if (mount_type != 1) return false;

    PrismString32 ps{};
    ps.vtable      = reinterpret_cast<void**>(g_exe_base + RVA_PRISM_STR_VT);
    ps.data        = reinterpret_cast<char*>(g_exe_base + RVA_EMPTY_STR);
    ps.len         = 0;
    ps.cap         = 0;
    ps.alloc_block = nullptr;

    auto* vtbl = *reinterpret_cast<void***>(ufs_file);
    using fn_get_vpath_t = uint8_t (*)(void*, PrismString32*);
    const auto get_vpath = reinterpret_cast<fn_get_vpath_t>(vtbl[0x58 / 8]);
    const uint8_t ok = get_vpath(ufs_file, &ps);
    bool is_def = false;
    if (ok && ps.data && ps.len > 5 && std::memcmp(ps.data, "/def/", 5) == 0) {
        out_path.assign(ps.data, ps.len);
        is_def = true;
    }
    g_prism_str_dtor(&ps);
    return is_def;
}

uint64_t detour_sii_read_file(char** out_buf, int64_t* out_size, void* ufs_file) {
    std::string vpath;
    if (!out_buf || !out_size || !g_file_size || !g_op_new_arr || !g_op_delete ||
        !extract_ufs_def_path(ufs_file, vpath)) {
        return g_hook_sii_read.orig<fn_sii_read_file_t>()(out_buf, out_size, ufs_file);
    }

    const double t0 = now_ms();
    const int64_t fsize = static_cast<int64_t>(g_file_size(ufs_file));

    if (fsize >= 0 && fsize <= 32 * 1024 * 1024) {
        char* hit_buf = nullptr;
        {
            std::lock_guard<std::mutex> lock(g_def_text_mutex);
            if (ensure_def_text_cache_synced_locked()) {
                auto it = g_def_text_map.find(vpath);
                if (it != g_def_text_map.end() && it->second.len == static_cast<uint32_t>(fsize)) {
                    hit_buf = reinterpret_cast<char*>(g_op_new_arr(static_cast<uint64_t>(fsize) + 2));
                    if (hit_buf) {
                        if (fsize > 0) {
                            std::memcpy(hit_buf, g_def_text_blob.data() + it->second.off, static_cast<size_t>(fsize));
                        }
                        hit_buf[fsize]     = '\0';
                        hit_buf[fsize + 1] = '\0';
                    }
                }
            }
        }
        if (hit_buf) {
            if (*out_buf) g_op_delete(*out_buf);
            *out_buf  = hit_buf;
            *out_size = fsize;
            g_sii_read_hits.fetch_add(1, std::memory_order_relaxed);
            g_sii_read_hit_bytes.fetch_add(static_cast<uint64_t>(fsize), std::memory_order_relaxed);
            g_sii_read_hit_us.fetch_add(static_cast<uint64_t>((now_ms() - t0) * 1000.0), std::memory_order_relaxed);
            return 1;
        }
    }

    const uint64_t ok = g_hook_sii_read.orig<fn_sii_read_file_t>()(out_buf, out_size, ufs_file);
    const uint64_t dt_us = static_cast<uint64_t>((now_ms() - t0) * 1000.0);
    g_sii_read_misses.fetch_add(1, std::memory_order_relaxed);
    g_sii_read_miss_us.fetch_add(dt_us, std::memory_order_relaxed);

    if ((ok & 0xFF) != 0 && *out_buf && *out_size >= 0 && *out_size <= 32 * 1024 * 1024) {
        g_sii_read_miss_bytes.fetch_add(static_cast<uint64_t>(*out_size), std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(g_def_text_mutex);
        if (ensure_def_text_cache_synced_locked()) {
            def_text_store_locked(vpath, *out_buf, static_cast<uint32_t>(*out_size));
        }
    }
    return ok;
}

uint64_t detour_sii_include(uintptr_t* lexer, const char** inc_path_ptr) {
    if (!lexer || !inc_path_ptr || !*inc_path_ptr ||
        !g_op_new || !g_op_new_arr || !g_sii_inc_ctor || !g_yy_scan_buffer || !g_sii_inc_push) {
        return g_hook_sii_include.orig<fn_sii_include_t>()(lexer, inc_path_ptr);
    }

    const uint8_t forbid_inc = *reinterpret_cast<const uint8_t*>(reinterpret_cast<uintptr_t>(lexer) + 0x10a);
    const int32_t mount_type = *reinterpret_cast<const int32_t*>(lexer + 5);
    const char* inc = *inc_path_ptr;
    if (forbid_inc != 0 || mount_type != 1 || std::strstr(inc, "..") != nullptr) {
        return g_hook_sii_include.orig<fn_sii_include_t>()(lexer, inc_path_ptr);
    }

    std::string resolved;
    if (inc[0] == '/') {
        resolved = inc;
    } else {
        const uintptr_t cur_node = *lexer;
        const char* cur_path = cur_node ? *reinterpret_cast<const char* const*>(cur_node + 0x18) : nullptr;
        if (cur_path) {
            const char* slash = std::strrchr(cur_path, '/');
            if (slash) {
                resolved.assign(cur_path, static_cast<size_t>(slash + 1 - cur_path));
                resolved += inc;
            } else {
                resolved = inc;
            }
        } else {
            resolved = inc;
        }
    }

    if (resolved.size() <= 5 || std::memcmp(resolved.data(), "/def/", 5) != 0) {
        return g_hook_sii_include.orig<fn_sii_include_t>()(lexer, inc_path_ptr);
    }

    const double t0 = now_ms();
    char* hit_buf = nullptr;
    uint32_t hit_len = 0;
    {
        std::lock_guard<std::mutex> lock(g_def_text_mutex);
        if (ensure_def_text_cache_synced_locked()) {
            auto it = g_def_text_map.find(resolved);
            if (it != g_def_text_map.end()) {
                hit_len = it->second.len;
                hit_buf = reinterpret_cast<char*>(g_op_new_arr(static_cast<uint64_t>(hit_len) + 2));
                if (hit_buf) {
                    if (hit_len > 0) {
                        std::memcpy(hit_buf, g_def_text_blob.data() + it->second.off, hit_len);
                    }
                    hit_buf[hit_len]     = '\0';
                    hit_buf[hit_len + 1] = '\0';
                }
            }
        }
    }

    if (hit_buf) {
        PrismString32 ps{};
        ps.vtable      = reinterpret_cast<void**>(g_exe_base + RVA_PRISM_STR_VT);
        ps.data        = const_cast<char*>(resolved.c_str());
        ps.len         = static_cast<uint32_t>(resolved.size());
        ps.cap         = 0;
        ps.alloc_block = nullptr;

        void* node = g_op_new(0x48);
        g_sii_inc_ctor(node, const_cast<const char**>(&ps.data), 1);
        *reinterpret_cast<char**>(reinterpret_cast<uintptr_t>(node) + 0x38) = hit_buf;
        void* yybuf = g_yy_scan_buffer(hit_buf, static_cast<uint64_t>(hit_len) + 2);
        *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(node) + 0x40) = yybuf;

        const uintptr_t prev = *lexer;
        *lexer = 0;
        g_sii_inc_push(node, prev);
        g_sii_inc_push(lexer, reinterpret_cast<uintptr_t>(node));

        g_sii_inc_hits.fetch_add(1, std::memory_order_relaxed);
        g_sii_inc_hit_bytes.fetch_add(hit_len, std::memory_order_relaxed);
        g_sii_inc_hit_us.fetch_add(static_cast<uint64_t>((now_ms() - t0) * 1000.0), std::memory_order_relaxed);
        return 1;
    }

    const uint64_t ok = g_hook_sii_include.orig<fn_sii_include_t>()(lexer, inc_path_ptr);
    const uint64_t dt_us = static_cast<uint64_t>((now_ms() - t0) * 1000.0);
    g_sii_inc_misses.fetch_add(1, std::memory_order_relaxed);
    g_sii_inc_miss_us.fetch_add(dt_us, std::memory_order_relaxed);

    if ((ok & 0xFF) != 0 && *lexer != 0) {
        const uintptr_t new_node = *lexer;
        const char* buf = *reinterpret_cast<const char* const*>(new_node + 0x38);
        const uintptr_t yybuf = *reinterpret_cast<const uintptr_t*>(new_node + 0x40);
        const int32_t len = yybuf ? *reinterpret_cast<const int32_t*>(yybuf + 0x18) : -1;
        if (buf && len >= 0 && len <= 32 * 1024 * 1024) {
            g_sii_inc_miss_bytes.fetch_add(static_cast<uint64_t>(len), std::memory_order_relaxed);
            std::lock_guard<std::mutex> lock(g_def_text_mutex);
            if (ensure_def_text_cache_synced_locked()) {
                def_text_store_locked(resolved, buf, static_cast<uint32_t>(len));
            }
        }
    }
    return ok;
}

uint64_t detour_sii_fixup(void* sii_ctx) {
    const double t0 = now_ms();
    const uint64_t ok = g_hook_sii_fixup.orig<fn_sii_fixup_t>()(sii_ctx);
    g_sii_fixup_calls.fetch_add(1, std::memory_order_relaxed);
    g_sii_fixup_us.fetch_add(static_cast<uint64_t>((now_ms() - t0) * 1000.0), std::memory_order_relaxed);
    return ok;
}

uint8_t detour_sii_fixup_links(void* sii_ctx) {
    const double t0 = now_ms();
    const uint8_t ok = g_hook_sii_fixup_lnk.orig<fn_sii_fixup_links_t>()(sii_ctx);
    g_sii_fixup_links_us.fetch_add(static_cast<uint64_t>((now_ms() - t0) * 1000.0), std::memory_order_relaxed);
    return ok;
}

static void flush_and_log_sii_stats(const char* phase) {
    const uint64_t rh = g_sii_read_hits.load(std::memory_order_relaxed);
    const uint64_t rm = g_sii_read_misses.load(std::memory_order_relaxed);
    const uint64_t ih = g_sii_inc_hits.load(std::memory_order_relaxed);
    const uint64_t im = g_sii_inc_misses.load(std::memory_order_relaxed);
    if (rh + rm + ih + im > 0) {
        size_t n_cls = 0;
        AcquireSRWLockShared(&g_attr_tbl_lock);
        n_cls = g_attr_tables.size();
        ReleaseSRWLockShared(&g_attr_tbl_lock);
        log_msg(SCS_LOG_TYPE_message,
                "SiiDefOpt [%s]: .sii read hits=%llu (%.1f ms, %.1f MB) miss=%llu (%.1f ms, %.1f MB) | "
                "@include .sui hits=%llu (%.1f ms, %.1f MB) miss=%llu (%.1f ms, %.1f MB) | "
                "FastAttrLookup=%llu calls (%zu classes) | FastSiiLexer=%llu fast / %llu fallback | SiiFixup=%llu calls %.1f ms (links=%.1f ms)",
                phase,
                static_cast<unsigned long long>(rh),
                static_cast<double>(g_sii_read_hit_us.load(std::memory_order_relaxed)) * 0.001,
                static_cast<double>(g_sii_read_hit_bytes.load(std::memory_order_relaxed)) / (1024.0 * 1024.0),
                static_cast<unsigned long long>(rm),
                static_cast<double>(g_sii_read_miss_us.load(std::memory_order_relaxed)) * 0.001,
                static_cast<double>(g_sii_read_miss_bytes.load(std::memory_order_relaxed)) / (1024.0 * 1024.0),
                static_cast<unsigned long long>(ih),
                static_cast<double>(g_sii_inc_hit_us.load(std::memory_order_relaxed)) * 0.001,
                static_cast<double>(g_sii_inc_hit_bytes.load(std::memory_order_relaxed)) / (1024.0 * 1024.0),
                static_cast<unsigned long long>(im),
                static_cast<double>(g_sii_inc_miss_us.load(std::memory_order_relaxed)) * 0.001,
                static_cast<double>(g_sii_inc_miss_bytes.load(std::memory_order_relaxed)) / (1024.0 * 1024.0),
                static_cast<unsigned long long>(g_attr_lookup_calls.load(std::memory_order_relaxed)),
                n_cls,
                static_cast<unsigned long long>(g_sii_lex_fast_hits.load(std::memory_order_relaxed)),
                static_cast<unsigned long long>(g_sii_lex_fallbacks.load(std::memory_order_relaxed)),
                static_cast<unsigned long long>(g_sii_fixup_calls.load(std::memory_order_relaxed)),
                static_cast<double>(g_sii_fixup_us.load(std::memory_order_relaxed)) * 0.001,
                static_cast<double>(g_sii_fixup_links_us.load(std::memory_order_relaxed)) * 0.001);
    }
    save_def_text_disk_cache();
}

}
