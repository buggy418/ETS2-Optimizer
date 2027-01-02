#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <atomic>
#include <cfloat>
#include <condition_variable>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ets2opt {

using scs_result_t = int32_t;
constexpr scs_result_t SCS_RESULT_ok = 0;
constexpr uint32_t SCS_LOG_TYPE_message = 0;
constexpr uint32_t SCS_LOG_TYPE_warning = 1;
using scs_log_t = void (*)(int32_t type, const char* message);

struct scs_sdk_init_params_v100_t {
    const char* game_id;
    const char* game_name;
    uint32_t game_version;
    uint32_t _pad;
    scs_log_t log;
};

struct scs_telemetry_init_params_v100_t {
    scs_sdk_init_params_v100_t common;
};

#pragma pack(push, 1)
struct NavCost {
    uint16_t a;
    uint16_t b;
    uint16_t c;

    uint64_t pack() const noexcept {
        return static_cast<uint64_t>(a) |
               (static_cast<uint64_t>(b) << 16) |
               (static_cast<uint64_t>(c) << 32);
    }
};
#pragma pack(pop)
static_assert(sizeof(NavCost) == 6, "NavCost must be 6 bytes");

struct PrismArrayVtable {
    void* fn0;
    void* fn1;
    void* fn2;
    uint8_t (*reserve)(void* self, uint64_t new_cap);
};

template <typename T>
struct PrismArray {
    PrismArrayVtable* vtable;
    T* data;
    uint64_t size;
    uint64_t capacity;
};

struct PrismString {
    void* vtable;
    char* data;
    uint32_t len;
    uint32_t cap;
};

struct PrismString32 {
    void**   vtable;
    char*    data;
    uint32_t len;
    uint32_t cap;
    void*    alloc_block;
};
static_assert(sizeof(PrismString32) == 32, "PrismString32 must be 32 bytes");

constexpr uintptr_t RVA_STRING_INSERT     = 0x000f7800;
constexpr uintptr_t RVA_FILE_READ         = 0x000f8420;
constexpr uintptr_t RVA_FILE_SIZE         = 0x000f8820;
constexpr uintptr_t RVA_FIND_ATTR_BY_NAME = 0x000ff2f0;
constexpr uintptr_t RVA_UNIT_RELEASE      = 0x000ff360;
constexpr uintptr_t RVA_LOG_ERROR_FMT     = 0x000ffcc0;
constexpr uintptr_t RVA_SII_FIXUP_LINKS   = 0x00100ba0;
constexpr uintptr_t RVA_SII_FIXUP         = 0x00100ee0;
constexpr uintptr_t RVA_SII_READ_FILE     = 0x0010aa90;
constexpr uintptr_t RVA_OFFER_ARRAY_CLEAR = 0x0010de20;
constexpr uintptr_t RVA_PRISM_QSORT       = 0x0010f230;
constexpr uintptr_t RVA_FILE_OPEN         = 0x00114b60;
constexpr uintptr_t RVA_MEMFILE_CREATE    = 0x0011b760;
constexpr uintptr_t RVA_PRISM_STR_DTOR    = 0x0011d8e0;
constexpr uintptr_t RVA_UNIT_TOKENIZE     = 0x0012d4d0;
constexpr uintptr_t RVA_UNIT_REG_LOOKUP   = 0x0012dae0;
constexpr uintptr_t RVA_UNIT_GET_TOKEN    = 0x0012e120;
constexpr uintptr_t RVA_POOL_GROW_CHUNK   = 0x00132400;
constexpr uintptr_t RVA_SII_FLEX_LEXER    = 0x0013b0e0;
constexpr uintptr_t RVA_YY_SCAN_BUFFER    = 0x0013dbe0;
constexpr uintptr_t RVA_SII_INC_NODE_CTOR = 0x0013dcb0;
constexpr uintptr_t RVA_SII_INCLUDE       = 0x0013e230;
constexpr uintptr_t RVA_SII_INC_PUSH      = 0x0013e5d0;
constexpr uintptr_t RVA_ZIPFS_INIT        = 0x001458e0;
constexpr uintptr_t RVA_PREFAB_STAT_READ  = 0x001493d0;
constexpr uintptr_t RVA_SHA256_CREATE     = 0x00150290;
constexpr uintptr_t RVA_NAVCOST_APPEND    = 0x00261170;
constexpr uintptr_t RVA_DIJKSTRA_RUN      = 0x004ce9c0;
constexpr uintptr_t RVA_FIND_ROAD_NODE    = 0x004d2560;
constexpr uintptr_t RVA_RG_GET_NEIGHBORS  = 0x004cc140;
constexpr uintptr_t RVA_RG_CALC_GEOM      = 0x004cc570;
constexpr uintptr_t RVA_RG_BUILD_PAIRS    = 0x004d1fd0;
constexpr uintptr_t RVA_ROAD_GRAPH_BUILD  = 0x004d26d0;
constexpr uintptr_t RVA_RG_CALC_COST      = 0x004d3ae0;
constexpr uintptr_t RVA_RG_RESIZE_RANGES  = 0x004d67e0;
constexpr uintptr_t RVA_HASH_ROAD_GRAPH   = 0x004cf5f0;
constexpr uintptr_t RVA_MAP_SECTOR_ONE    = 0x0044efa0;
constexpr uintptr_t RVA_MAP_SECTOR_LOAD   = 0x004567a0;
constexpr uintptr_t RVA_MAP_SECTOR_MERGE  = 0x0045ee20;
constexpr uintptr_t RVA_GARAGE_QUADTREES  = 0x0045fa90;
constexpr uintptr_t RVA_GARAGE_SET_QT     = 0x00460140;
constexpr uintptr_t RVA_CMP_ITEM_UID      = 0x004621f0;
constexpr uintptr_t RVA_CMP_NODE_UID      = 0x00462220;
constexpr uintptr_t RVA_NODE_POOL_ALLOC   = 0x004910a0;
constexpr uintptr_t RVA_ROUTETASK_CTOR    = 0x004956a0;
constexpr uintptr_t RVA_STUB_POOL_ALLOC   = 0x00495cc0;
constexpr uintptr_t RVA_GEN_UID           = 0x00498ae0;
constexpr uintptr_t RVA_CARGO_ASSIGN      = 0x006f95d0;
constexpr uintptr_t RVA_LINK_CITIES       = 0x006fe200;
constexpr uintptr_t RVA_COLLECT_PREFABS1  = 0x007066a0;
constexpr uintptr_t RVA_COLLECT_PREFABS2  = 0x00706900;
constexpr uintptr_t RVA_PREFAB_LIST_PUSH  = 0x007085b0;
constexpr uintptr_t RVA_HASH_ROUTE_DATA   = 0x0079d8b0;
constexpr uintptr_t RVA_NAVCACHE_CAP_CMP  = 0x0079f450;
constexpr uintptr_t RVA_ROUTEDATA_GEN     = 0x0079fd00;
constexpr uintptr_t RVA_ROUTEDATA_CAP_CMP = 0x007a0174;
constexpr uintptr_t RVA_COMPANY_FINALIZE  = 0x00839f30;
constexpr uintptr_t RVA_MP_CALC_MOD_HASHES = 0x00533430;
constexpr uintptr_t RVA_MP_CREATE_MODS_CTX = 0x005357b0;
constexpr uintptr_t RVA_ECONOMY_RESET     = 0x00881700;
constexpr uintptr_t RVA_MODHASH_TICK      = 0x008b2340;
constexpr uintptr_t RVA_MODHASH_FINISH    = 0x008b2be0;
constexpr uintptr_t RVA_NAVCACHE_PATH     = 0x009391c0;
constexpr uintptr_t RVA_NAVCACHE_HASH     = 0x009394d0;
constexpr uintptr_t RVA_NAVCACHE_LOAD     = 0x009395c0;
constexpr uintptr_t RVA_NAVCACHE_GENERATE = 0x00939960;
constexpr uintptr_t RVA_CONVOY_INIT_CHK   = 0x00a129d0;
constexpr uintptr_t RVA_NAVGENTASK_CTOR   = 0x00a98470;
constexpr uintptr_t RVA_NAVCOST_INTERN    = 0x00a98fe0;
constexpr uintptr_t RVA_NAVCOST_SORTREMAP = 0x00a99070;
constexpr uintptr_t RVA_COMPANY_NAV_LOAD  = 0x00a9a0f0;
constexpr uintptr_t RVA_FERRY_NAV_LOAD    = 0x00a9abb0;
constexpr uintptr_t RVA_GARAGE_FINISH     = 0x00acf590;
constexpr uintptr_t RVA_QUADTREE_CTOR     = 0x01402630;
constexpr uintptr_t RVA_MP_SESSION_CLOSE  = 0x016a96f0;
constexpr uintptr_t RVA_MP_CLIENT_UPDATE  = 0x016ba5a0;
constexpr uintptr_t RVA_MP_CLIENT_TIMEOUT = 0x016ba749;
constexpr uintptr_t RVA_MP_HOST_TIMEOUT   = 0x016ce977;
constexpr uintptr_t RVA_OP_NEW            = 0x01d55458;
constexpr uintptr_t RVA_OP_DELETE         = 0x01d556e4;
constexpr uintptr_t RVA_OP_NEW_ARR        = 0x01d55bf0;
constexpr uintptr_t RVA_EMPTY_STR         = 0x01e2862e;
constexpr uintptr_t RVA_PRISM_STR_VT      = 0x022238b0;
constexpr uintptr_t RVA_PREFAB_STAT_VT2   = 0x022252b0;
constexpr uintptr_t RVA_PREFAB_STAT_VT1   = 0x02228660;
constexpr uintptr_t RVA_DIJKSTRA_NODE_VT  = 0x022a37d8;
constexpr uintptr_t RVA_MEMFILE_VT        = 0x02229c10;
constexpr uintptr_t RVA_MEMFILE_CHUNK_VT  = 0x02229ca8;
constexpr uintptr_t RVA_UNIT_TOKEN_VT     = 0x0222eaa8;
constexpr uintptr_t RVA_STR_DUP_NODE_ITEM = 0x022980e0;
constexpr uintptr_t RVA_STR_DUP_ITEM_UID  = 0x02298158;
constexpr uintptr_t RVA_NAVGENTASK_VT     = 0x02360a10;
constexpr uintptr_t RVA_CONVOY_INIT_FLAG  = 0x0273ddef;
constexpr uintptr_t RVA_ASYNC_DEV_TABLE   = 0x027974c8;
constexpr uintptr_t RVA_ASYNC_DEV_COUNT   = 0x027974d0;
constexpr uintptr_t RVA_NODE_DEFAULT_QUAT = 0x027977e0;
constexpr uintptr_t RVA_VERSION_STR_PTR   = 0x02d997d8;
constexpr uintptr_t RVA_PREFAB_STAT_KEY   = 0x02dd7a70;
constexpr uintptr_t RVA_UNIT_REG_TABLES   = 0x030adec0;
constexpr uintptr_t RVA_UNIT_RW_CS        = 0x030ae4d0;
constexpr uintptr_t RVA_UNIT_RW_READERS   = 0x030ae4f8;
constexpr uintptr_t RVA_UNIT_RW_WAIT_RD   = 0x030ae4fc;
constexpr uintptr_t RVA_UNIT_RW_WRITERS   = 0x030ae500;
constexpr uintptr_t RVA_UNIT_RW_RD_EVT    = 0x030ae508;
constexpr uintptr_t RVA_UNIT_RW_WR_EVT    = 0x030ae510;
constexpr uintptr_t RVA_UNIT_RW_WR_FLAG   = 0x030ae518;
constexpr uintptr_t RVA_UNIT_NAME_TABLE   = 0x030ae520;
constexpr uintptr_t RVA_STUB_POOL_BASE     = 0x036acf00;
constexpr uintptr_t RVA_STUB_FREELIST_HEAD = 0x036acf08;
constexpr uintptr_t RVA_STUB_ALLOC_COUNT   = 0x036acf10;
constexpr uintptr_t RVA_STUB_SRW_LOCK      = 0x036acf48;
constexpr uintptr_t RVA_NODE_POOL_BASE     = 0x036ada40;
constexpr uintptr_t RVA_NODE_FREELIST_HEAD = 0x036ada48;
constexpr uintptr_t RVA_NODE_ALLOC_COUNT   = 0x036ada50;
constexpr uintptr_t RVA_NODE_SRW_LOCK      = 0x036ada88;
constexpr uintptr_t RVA_GLOBAL_WORLD_PTR  = 0x03717168;
constexpr uintptr_t RVA_YY_LENG           = 0x0309ade8;
constexpr uintptr_t RVA_YY_TEXT           = 0x0309b7d8;
constexpr uintptr_t RVA_YY_HOLD_CHAR      = 0x036dc486;
constexpr uintptr_t RVA_YY_START          = 0x036e6e94;
constexpr uintptr_t RVA_YY_INIT           = 0x036e6ee4;
constexpr uintptr_t RVA_YY_C_BUF_P        = 0x036e7bb0;
constexpr uintptr_t RVA_YY_BUF_STACK_TOP  = 0x036e7bd0;
constexpr uintptr_t RVA_YY_BUF_STACK      = 0x036e7bd8;
constexpr uintptr_t RVA_RG_FLT_INV256     = 0x02573d6c;
constexpr uintptr_t RVA_RG_DBL_HALF       = 0x02574770;
constexpr uintptr_t RVA_RG_DBL_SCALE256   = 0x02574bb0;
constexpr uintptr_t RVA_RG_DBL_SECTOR     = 0x02574bf8;
constexpr uintptr_t RVA_RG_FLT_ALT_MUL    = 0x02574d90;
constexpr uintptr_t RVA_RG_FLT_MAX        = 0x0257548c;
constexpr uintptr_t RVA_RG_DBL_NEG_HALF   = 0x025756b0;
constexpr uintptr_t RVA_RG_FLT_MUL1       = 0x0273e11c;
constexpr uintptr_t RVA_RG_FLT_MUL2       = 0x0273e120;
constexpr uintptr_t RVA_RG_FLAG_ALT       = 0x030ac90a;
constexpr uintptr_t RVA_GLOBAL_GAME_PTR   = 0x037171a8;
constexpr uintptr_t RVA_GLOBAL_MPMGR_PTR  = 0x037171f8;
constexpr uintptr_t RVA_MP_SESSION_STARTED = 0x00533760;
constexpr uintptr_t RVA_ECON_4AB6D0        = 0x004ab6d0;
constexpr uintptr_t RVA_COLLECT_TARGETS    = 0x007bcc20;
constexpr uintptr_t RVA_SKILL_MAX_DIST     = 0x00815f60;
constexpr uintptr_t RVA_TARGET_EXTRA_FLT   = 0x0078e840;
constexpr uintptr_t RVA_NAVCACHE_CLEAR_ENTITIES = 0x0079ed20;

scs_log_t g_scs_log = nullptr;
FILE* g_log_file = nullptr;
std::mutex g_log_mutex;

void log_msg(uint32_t level, const char* fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (g_log_file) {
        std::fprintf(g_log_file, "[ETS2-Optimizer] %s\n", buf);
        std::fflush(g_log_file);
    }
    if (g_scs_log) {
        char scs_buf[1100];
        std::snprintf(scs_buf, sizeof(scs_buf), "[ETS2-Optimizer] %s", buf);
        g_scs_log(static_cast<int32_t>(level), scs_buf);
    }
}

double now_ms() {
    static LARGE_INTEGER freq = []() {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return f;
    }();
    LARGE_INTEGER t{};
    QueryPerformanceCounter(&t);
    return (static_cast<double>(t.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart);
}

struct TrampolineHook {
    const char* name = nullptr;
    uint8_t* target = nullptr;
    uint8_t* trampoline = nullptr;
    uint8_t saved[32]{};
    size_t patch_len = 0;
    bool installed = false;

    bool install(uintptr_t base, uintptr_t rva, const uint8_t* expected, size_t expected_len,
                 size_t stolen_len, void* detour, size_t trampoline_skip = 0) {
        if (stolen_len < 14 || stolen_len > sizeof(saved) || trampoline_skip >= stolen_len) return false;
        target = reinterpret_cast<uint8_t*>(base + rva);
        if (std::memcmp(target, expected, expected_len) != 0) {
            log_msg(SCS_LOG_TYPE_warning,
                    "Signature mismatch for %s at RVA 0x%llx - skipping hook safely.",
                    name, static_cast<unsigned long long>(rva));
            return false;
        }

        trampoline = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!trampoline) return false;

        std::memcpy(saved, target, stolen_len);
        const size_t copy_len = stolen_len - trampoline_skip;
        std::memcpy(trampoline, saved + trampoline_skip, copy_len);

        uint8_t* jmp_back = trampoline + copy_len;
        jmp_back[0] = 0xFF;
        jmp_back[1] = 0x25;
        std::memset(jmp_back + 2, 0, 4);
        uint64_t ret_addr = reinterpret_cast<uint64_t>(target + stolen_len);
        std::memcpy(jmp_back + 6, &ret_addr, 8);

        DWORD old_prot = 0;
        if (!VirtualProtect(target, stolen_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            VirtualFree(trampoline, 0, MEM_RELEASE);
            trampoline = nullptr;
            return false;
        }

        target[0] = 0xFF;
        target[1] = 0x25;
        std::memset(target + 2, 0, 4);
        uint64_t dst_addr = reinterpret_cast<uint64_t>(detour);
        std::memcpy(target + 6, &dst_addr, 8);
        for (size_t i = 14; i < stolen_len; ++i) {
            target[i] = 0x90;
        }

        DWORD dummy = 0;
        VirtualProtect(target, stolen_len, old_prot, &dummy);
        FlushInstructionCache(GetCurrentProcess(), target, stolen_len);
        FlushInstructionCache(GetCurrentProcess(), trampoline, 64);

        patch_len = stolen_len;
        installed = true;
        return true;
    }

    void uninstall() {
        if (!installed || !target) return;
        DWORD old_prot = 0;
        if (VirtualProtect(target, patch_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            std::memcpy(target, saved, patch_len);
            DWORD dummy = 0;
            VirtualProtect(target, patch_len, old_prot, &dummy);
            FlushInstructionCache(GetCurrentProcess(), target, patch_len);
        }
        if (trampoline) {
            VirtualFree(trampoline, 0, MEM_RELEASE);
            trampoline = nullptr;
        }
        installed = false;
    }

    template <typename Fn>
    Fn orig() const noexcept {
        return reinterpret_cast<Fn>(trampoline);
    }
};

using fn_string_insert_t   = uint8_t (*)(PrismString* dst, const char** src, uint32_t pos, uint64_t src_off, uint64_t src_len);
using fn_file_read_t       = uint8_t (*)(void* file, void* dst, uint64_t len);
using fn_file_size_t       = uint64_t (*)(void* file);
using fn_file_open_t       = void** (*)(void** out_file, const char** path_ptr, int32_t mode, uint32_t flags);
using fn_memfile_create_t  = void** (*)(void** out_file, const void* buf, uint64_t len, const char** name_ptr);
using fn_navcost_append_t  = void (*)(PrismArray<NavCost>* arr, const NavCost* key);
using fn_navcost_intern_t  = uint64_t (*)(PrismArray<NavCost>* arr, const NavCost* key);
using fn_navcost_sort_t    = void (*)(PrismArray<NavCost>* arr, PrismArray<uint16_t>* out_remap);
using fn_navcache_path_t   = void (*)(void* rcx, PrismString* out_path, const uint8_t* sha256, void* r9);
using fn_sha256_create_t   = void** (*)(void** out_sha);
using fn_hash_road_graph_t = void (*)(void* road_graph, void* sha);
using fn_hash_route_data_t = void (*)(void* map, void* sha);
using fn_navcache_hash_t   = uint64_t (*)(void* map, uint8_t* out_sha256, PrismArray<void*>* companies, PrismArray<void*>* ferries);
using fn_navcache_load_t   = uint64_t (*)(void* map, void* companies, void* ferries);
using fn_navcache_gen_t    = void (*)(void* map, void* companies, void* ferries, uint8_t flag);
using fn_cargo_assign_t    = void (*)(void* companies);
using fn_company_finalize_t = uint64_t (*)(void* company);
using fn_entity_nav_load_t = uint64_t (*)(void* self, void* file, PrismArray<void*>* sorted_items);
using fn_modhash_tick_t     = uint8_t (*)(void* self, int64_t* deadline);
using fn_modhash_finish_t   = uint8_t (*)(void* self);
using fn_navgentask_ctor_t  = void* (*)(void* self, void* p2, void* p3, uint32_t p4, uint64_t p5, void* p6, void* p7);
using fn_dijkstra_run_t     = void (*)(void* task);
using fn_mp_client_update_t = void (*)(void* client);
using fn_mp_session_close_t = void (*)(void* mp_mgr, uint8_t reason);
using fn_mp_calc_mod_hashes_t = uint64_t (*)(void* mp_mgr);
using fn_mp_create_mods_ctx_t = uint64_t (*)(void* mp_mgr, void* dlc_ctx, void* mods_ctx, void* tag);
using fn_economy_reset_t    = uint64_t (*)(void* game_state, void* economy);
using fn_offer_clear_t      = void (*)(void* end_minus_8, void* start_minus_8);
using fn_unit_tokenize_t    = uint8_t (*)(void* out_token_arr, void* name_str);
using fn_unit_lookup_t      = void* (*)(void* name_str);
using fn_unit_get_token_t   = void (*)(uint64_t* out_tok, uint32_t unit_id, void* unit_ptr);
using fn_find_road_node_t   = int32_t (*)(void* road_graph, const void* target_loc);
using fn_zipfs_init_t       = uint64_t (*)(void* zipfs_ptr, uint32_t max_depth);
using fn_map_sector_load_t  = uint64_t (*)(void* sector_mgr, const char** map_base_path, int32_t pass, void* sector_arr_opt);
using fn_sector_load_one_t  = uint8_t (*)(void* sector, const char** map_base_path, int32_t sub_pass, uint8_t editor_flag);
using fn_map_sector_merge_t = uint64_t (*)(PrismArray<void*>* merged_items, PrismArray<void*>* merged_nodes,
                                           PrismArray<void*>* new_items, PrismArray<void*>* new_nodes,
                                           PrismArray<void*>* old_items, PrismArray<void*>* old_nodes);
using fn_log_error_fmt_t    = uint64_t (*)(const void* fmt, ...);
using fn_pool_grow_chunk_t  = uint8_t (*)(void* pool_base, uint64_t elem_size);
using fn_gen_uid_t          = uint64_t (*)();
using fn_stub_alloc_t       = int64_t* (*)(void* unused_rcx, int64_t uid, int64_t p3);
using fn_node_alloc_t       = uint64_t* (*)(void* unused_rcx, uint64_t uid);
using fn_prism_qsort_t      = void (*)(void** arr, uint64_t count, const void* cmp_ctx);
using fn_routedata_gen_t    = void (*)(void* world, uint64_t p2);
using fn_routetask_ctor_t   = void** (*)(void* world, void** out_task, uint8_t p3, uint8_t p4, void* p5, void* p6, void* p7);
using fn_find_attr_t        = uintptr_t (*)(uintptr_t class_desc, const char** attr_name_ptr);
using fn_sii_read_file_t    = uint64_t (*)(char** out_buf, int64_t* out_size, void* ufs_file);
using fn_sii_include_t      = uint64_t (*)(uintptr_t* lexer, const char** inc_path_ptr);
using fn_sii_fixup_t        = uint64_t (*)(void* sii_ctx);
using fn_sii_fixup_links_t  = uint8_t (*)(void* sii_ctx);
using fn_prism_str_dtor_t   = void (*)(void* str32);
using fn_yy_scan_buffer_t   = void* (*)(char* buf, uint64_t size_with_eob);
using fn_sii_inc_ctor_t     = void* (*)(void* node, const char** path_ptr, int32_t mount_type);
using fn_sii_inc_push_t     = void* (*)(void* dst_slot, uintptr_t node);
using fn_op_new_t           = void* (*)(uint64_t size);
using fn_op_delete_t        = void (*)(void* ptr);
using fn_unit_release_t     = void (*)(uintptr_t unit);
using fn_garage_finish_t    = void (*)(uintptr_t garage_ctx);
using fn_garage_qt_ctor_t   = void* (*)(void* mem);
using fn_garage_set_qt_t    = void (*)(void* slot, void* qt);
using fn_garage_quadtrees_t = void (*)(void* items_arr, void* qt0, void* qt1, void* qt2, void* qt3);
using fn_link_cities_t      = void (*)(PrismArray<uintptr_t>* cities, PrismArray<uintptr_t>* countries);
using fn_collect_prefabs_t  = uint64_t (*)(void* out_list, PrismArray<uintptr_t>* prefabs);
using fn_prefab_stat_read_t = int64_t (*)(uint32_t* out_vals, uint64_t max_vals, const uint64_t* key, const void* stat_buf);
using fn_prefab_list_push_t = void (*)(void* out_list, const void* entry_80b);
using fn_sii_lexer_t        = uint64_t (*)(uintptr_t* lex);
using fn_road_graph_build_t = void (*)(void* rg, uint32_t p2, void* items, uint64_t p4, void* filter);
using fn_mp_session_started_t = void (*)(void* mp_mgr);
using fn_econ_4ab6d0_t        = void (*)(void* econ);
using fn_collect_targets_t    = uint64_t (*)(void* src_comp, void* out_arr, void* unused_r8, void* skills,
                                             void* cargo, const uint64_t* req_tok, float pref_dist, void* extra_flt);
using fn_skill_max_dist_t     = float (*)(void* skills);
using fn_target_extra_flt_t   = uint8_t (*)(void* flt, void* src_comp, void* dst_comp, uint8_t flag);
using fn_navcache_clear_t     = void (*)(void* rcx, void* entities);

uintptr_t            g_exe_base       = 0;
fn_string_insert_t   g_string_insert  = nullptr;
fn_file_read_t       g_file_read      = nullptr;
fn_file_size_t       g_file_size      = nullptr;
fn_memfile_create_t  g_memfile_create = nullptr;
fn_sha256_create_t   g_sha256_create  = nullptr;
fn_hash_road_graph_t g_hash_roadgraph = nullptr;
fn_hash_route_data_t g_hash_routedata = nullptr;
fn_navcost_append_t   g_navcost_append   = nullptr;
fn_company_finalize_t g_company_finalize = nullptr;
fn_offer_clear_t      g_offer_clear      = nullptr;
fn_unit_tokenize_t    g_unit_tokenize    = nullptr;
fn_unit_get_token_t   g_unit_get_token   = nullptr;
fn_find_road_node_t   g_find_road_node   = nullptr;
fn_mp_calc_mod_hashes_t g_mp_calc_mod_hashes = nullptr;

static bool compute_active_modset_digest(uint8_t out_digest[32]);
static bool load_static_map_hash_from_disk(const uint8_t modset_digest[32], uint8_t out_static_digest[32]);
static void save_static_map_hash_to_disk(const uint8_t modset_digest[32], const uint8_t static_digest[32]);
static void clear_road_csr_cache();

TrampolineHook g_hook_fileopen {"FUN_140114b60 (NavCacheRamBuffer)"};
TrampolineHook g_hook_intern   {"FUN_140a98fe0 (NavCostIntern)"};
TrampolineHook g_hook_sort     {"FUN_140a99070 (NavCostSortRemap)"};
TrampolineHook g_hook_navpath  {"FUN_1409391c0 (NavCachePath)"};
TrampolineHook g_hook_navhash  {"FUN_1409394d0 (NavCacheStableHash)"};
TrampolineHook g_hook_navload  {"FUN_1409395c0 (NavCacheLoad)"};
TrampolineHook g_hook_navclear {"FUN_14079ed20 (NavCacheClearFlush)"};
TrampolineHook g_hook_navgen   {"FUN_140939960 (NavCacheGenerate)"};
TrampolineHook g_hook_cargo    {"FUN_1406f95d0 (CompanyCargoAssign)"};
TrampolineHook g_hook_compnav  {"FUN_140a9a0f0 (CompanyNavBulkLoad)"};
TrampolineHook g_hook_ferrynav {"FUN_140a9abb0 (FerryNavBulkLoad)"};
TrampolineHook g_hook_modhash        {"FUN_1408b2340 (ConvoyModHashCache)"};
TrampolineHook g_hook_modhash_finish {"FUN_1408b2be0 (ConvoyModHashFinish)"};
TrampolineHook g_hook_navtask_ctor   {"FUN_140a98470 (NavGen16ThreadPool)"};
TrampolineHook g_hook_dijkstra_run   {"FUN_1404ce9c0 (Fast4AryDijkstra)"};
TrampolineHook g_hook_mp_client_upd  {"FUN_1416ba5a0 (ConvoyLoadGrace)"};
TrampolineHook g_hook_mp_sess_close  {"FUN_1416a96f0 (ConvoyDisconnectDiag)"};
TrampolineHook g_hook_mp_create_mods_ctx {"FUN_1405357b0 (ConvoyJoinModHashFix)"};
TrampolineHook g_hook_econ_reset     {"FUN_140881700 (EconomyResetGuard)"};
TrampolineHook g_hook_unit_lookup    {"FUN_14012dae0 (FastUnitRegistryLookup)"};
TrampolineHook g_hook_zipfs_init     {"FUN_1401458e0 (ZipfsBulkMountCache)"};
TrampolineHook g_hook_map_sectors    {"FUN_1404567a0 (MapSectorPrefetch)"};
TrampolineHook g_hook_sector_one     {"FUN_14044efa0 (MapSectorParallelParse)"};
TrampolineHook g_hook_sector_merge   {"FUN_14045ee20 (MapSectorFastMerge)"};
TrampolineHook g_hook_stub_alloc     {"FUN_140495cc0 (TlsStubPoolBatch)"};
TrampolineHook g_hook_node_alloc     {"FUN_1404910a0 (TlsNodePoolBatch)"};
TrampolineHook g_hook_file_read      {"FUN_1400f8420 (FastMemFileRead)"};
TrampolineHook g_hook_prism_qsort    {"FUN_14010f230 (ParallelMapSort)"};
TrampolineHook g_hook_routedata      {"FUN_14079fd00 (RouteDataGen16Thread)"};

void* g_memfile_vtbl_ptr       = nullptr;
void* g_memfile_chunk_vtbl_ptr = nullptr;
TrampolineHook g_hook_routetask      {"FUN_1404956a0 (RouteTaskPoolRedirect)"};
TrampolineHook g_hook_find_attr      {"FUN_1400ff2f0 (FastAttrLookup)"};
TrampolineHook g_hook_sii_read       {"FUN_14010aa90 (DefTextCacheRead)"};
TrampolineHook g_hook_sii_include    {"FUN_14013e230 (DefTextCacheInclude)"};
TrampolineHook g_hook_sii_fixup      {"FUN_140100ee0 (SiiFixupTimer)"};
TrampolineHook g_hook_sii_fixup_lnk  {"FUN_140100ba0 (SiiFixupLinksTimer)"};
TrampolineHook g_hook_garage_finish  {"FUN_140acf590 (FastGarageUpdate)"};
TrampolineHook g_hook_link_cities    {"FUN_1406fe200 (FastLinkCities)"};
TrampolineHook g_hook_collect_pref1  {"FUN_1407066a0 (ParallelCollectPrefabs1)"};
TrampolineHook g_hook_collect_pref2  {"FUN_140706900 (ParallelCollectPrefabs2)"};
TrampolineHook g_hook_sii_lexer      {"FUN_14013b0e0 (FastSiiLexer)"};
TrampolineHook g_hook_road_build     {"FUN_1404d26d0 (ParallelRoadGraphBuild)"};
TrampolineHook g_hook_mp_sess_start  {"FUN_140533760 (ConvoySessionStartTimer)"};
TrampolineHook g_hook_econ_4ab6d0    {"FUN_1404ab6d0 (ConvoyEconTimer)"};
TrampolineHook g_hook_collect_tgts   {"FUN_1407bcc20 (FastCollectValidTargets)"};

static void mark_def_text_recheck();
static void flush_and_log_sii_stats(const char* phase);

std::atomic<bool> g_in_routedata_gen{false};
uint8_t* g_route_cap_addr    = nullptr;
uint8_t  g_route_cap_orig    = 0x0A;
bool     g_route_cap_patched = false;

uint8_t* g_mp_client_to_addr = nullptr;
uint32_t g_mp_client_to_orig = 0;
bool     g_mp_client_to_patched = false;

uint8_t* g_mp_host_to_addr = nullptr;
uint32_t g_mp_host_to_orig = 0;
bool     g_mp_host_to_patched = false;

std::atomic<bool> g_in_navcache_generate{false};
std::atomic<uint64_t> g_navgen_dijkstra_us{0};
std::atomic<uint32_t> g_navgen_task_count{0};

uint8_t* g_cap_patch_addr = nullptr;
uint8_t  g_cap_orig_byte  = 0x0A;
bool     g_cap_patched    = false;

}
