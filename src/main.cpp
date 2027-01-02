#include "common.hpp"
#include "map_sectors.hpp"
#include "navcache.hpp"
#include "convoy_mp.hpp"
#include "def_sii.hpp"
#include "navgen_dijkstra.hpp"
#include "world_load.hpp"

namespace ets2opt {
void install_all_optimizations() {
    const uintptr_t base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    g_exe_base               = base;
    g_memfile_vtbl_ptr       = reinterpret_cast<void*>(base + RVA_MEMFILE_VT);
    g_memfile_chunk_vtbl_ptr = reinterpret_cast<void*>(base + RVA_MEMFILE_CHUNK_VT);
    g_string_insert          = reinterpret_cast<fn_string_insert_t>(base + RVA_STRING_INSERT);
    g_file_read      = reinterpret_cast<fn_file_read_t>(base + RVA_FILE_READ);
    g_file_size      = reinterpret_cast<fn_file_size_t>(base + RVA_FILE_SIZE);
    g_memfile_create = reinterpret_cast<fn_memfile_create_t>(base + RVA_MEMFILE_CREATE);
    g_sha256_create  = reinterpret_cast<fn_sha256_create_t>(base + RVA_SHA256_CREATE);
    g_hash_roadgraph = reinterpret_cast<fn_hash_road_graph_t>(base + RVA_HASH_ROAD_GRAPH);
    g_hash_routedata = reinterpret_cast<fn_hash_route_data_t>(base + RVA_HASH_ROUTE_DATA);
    g_navcost_append   = reinterpret_cast<fn_navcost_append_t>(base + RVA_NAVCOST_APPEND);
    g_company_finalize = reinterpret_cast<fn_company_finalize_t>(base + RVA_COMPANY_FINALIZE);
    g_offer_clear      = reinterpret_cast<fn_offer_clear_t>(base + RVA_OFFER_ARRAY_CLEAR);
    g_unit_tokenize    = reinterpret_cast<fn_unit_tokenize_t>(base + RVA_UNIT_TOKENIZE);
    g_unit_get_token   = reinterpret_cast<fn_unit_get_token_t>(base + RVA_UNIT_GET_TOKEN);
    g_find_road_node   = reinterpret_cast<fn_find_road_node_t>(base + RVA_FIND_ROAD_NODE);
    g_mp_calc_mod_hashes = reinterpret_cast<fn_mp_calc_mod_hashes_t>(base + RVA_MP_CALC_MOD_HASHES);
    g_prism_str_dtor   = reinterpret_cast<fn_prism_str_dtor_t>(base + RVA_PRISM_STR_DTOR);
    g_yy_scan_buffer   = reinterpret_cast<fn_yy_scan_buffer_t>(base + RVA_YY_SCAN_BUFFER);
    g_sii_inc_ctor     = reinterpret_cast<fn_sii_inc_ctor_t>(base + RVA_SII_INC_NODE_CTOR);
    g_sii_inc_push     = reinterpret_cast<fn_sii_inc_push_t>(base + RVA_SII_INC_PUSH);
    g_op_new           = reinterpret_cast<fn_op_new_t>(base + RVA_OP_NEW);
    g_op_new_arr       = reinterpret_cast<fn_op_new_t>(base + RVA_OP_NEW_ARR);
    g_op_delete        = reinterpret_cast<fn_op_delete_t>(base + RVA_OP_DELETE);
    g_unit_release     = reinterpret_cast<fn_unit_release_t>(base + RVA_UNIT_RELEASE);
    g_garage_qt_ctor   = reinterpret_cast<fn_garage_qt_ctor_t>(base + RVA_QUADTREE_CTOR);
    g_garage_set_qt    = reinterpret_cast<fn_garage_set_qt_t>(base + RVA_GARAGE_SET_QT);
    g_garage_quadtrees = reinterpret_cast<fn_garage_quadtrees_t>(base + RVA_GARAGE_QUADTREES);
    g_prefab_stat_read = reinterpret_cast<fn_prefab_stat_read_t>(base + RVA_PREFAB_STAT_READ);
    g_prefab_list_push = reinterpret_cast<fn_prefab_list_push_t>(base + RVA_PREFAB_LIST_PUSH);

    log_msg(SCS_LOG_TYPE_message, "Initializing on eurotrucks2.exe base=0x%llx",
            static_cast<unsigned long long>(base));

    static const uint8_t sig_fileopen[] = {0x48,0x89,0x6c,0x24,0x10, 0x48,0x89,0x74,0x24,0x18, 0x48,0x89,0x7c,0x24,0x20};
    static const uint8_t sig_intern[]   = {0x48,0x89,0x5c,0x24,0x08, 0x48,0x89,0x6c,0x24,0x10, 0x48,0x89,0x74,0x24,0x18};
    static const uint8_t sig_sort[]     = {0x40,0x55, 0x41,0x54, 0x41,0x56, 0x41,0x57, 0x48,0x8d,0x6c,0x24,0xc1, 0x48,0x81,0xec,0xc8,0x00,0x00,0x00};
    static const uint8_t sig_navpath[]  = {0x48,0x8b,0xc4, 0x4c,0x89,0x48,0x20, 0x55, 0x41,0x57, 0x48,0x8d,0xa8,0x48,0xfe,0xff,0xff};
    static const uint8_t sig_navhash[]  = {0x48,0x89,0x5c,0x24,0x08, 0x48,0x89,0x6c,0x24,0x10, 0x48,0x89,0x74,0x24,0x18};
    static const uint8_t sig_navload[]  = {0x4c,0x89,0x44,0x24,0x18, 0x48,0x89,0x54,0x24,0x10, 0x55, 0x53, 0x57, 0x41,0x55};
    static const uint8_t sig_navclear[] = {0x48,0x89,0x5c,0x24,0x08, 0x57, 0x48,0x83,0xec,0x20, 0x48,0x8b,0x5a,0x08};
    static const uint8_t sig_navgen[]   = {0x48,0x89,0x5c,0x24,0x18, 0x55, 0x56, 0x57, 0x41,0x56, 0x41,0x57, 0x48,0x83,0xec,0x70};
    static const uint8_t sig_cargo[]    = {0x48,0x89,0x4c,0x24,0x08, 0x55, 0x53, 0x56, 0x57, 0x41,0x54, 0x41,0x56, 0x48,0x8d,0xac,0x24,0x28,0xf6,0xff,0xff};
    static const uint8_t sig_entnav[]   = {0x48,0x89,0x5c,0x24,0x08, 0x4c,0x89,0x44,0x24,0x18, 0x48,0x89,0x54,0x24,0x10};
    static const uint8_t sig_modhash[]  = {0x40,0x53, 0x55, 0x57, 0x48,0x81,0xec,0x90,0x00,0x00,0x00, 0x48,0x8b,0x59,0x60};
    static const uint8_t sig_modfin[]   = {0x40,0x55, 0x53, 0x56, 0x57, 0x41,0x54, 0x41,0x56, 0x41,0x57, 0x48,0x8d,0x6c,0x24,0xd9};
    static const uint8_t sig_navtask[]  = {0x48,0x89,0x5c,0x24,0x08, 0x48,0x89,0x6c,0x24,0x10, 0x56, 0x57, 0x41,0x56, 0x48,0x83,0xec,0x40};
    static const uint8_t sig_dijkstra[] = {0x4c,0x8b,0xdc, 0x55, 0x41,0x57, 0x49,0x8d,0x6b,0x98, 0x48,0x81,0xec,0x58,0x01,0x00,0x00};
    static const uint8_t sig_mp_cli[]   = {0x40,0x56, 0x48,0x83,0xec,0x30, 0x48,0x8b,0xf1, 0x48,0x89,0x5c,0x24,0x50};
    static const uint8_t sig_mp_close[] = {0x40,0x53, 0x48,0x83,0xec,0x20, 0x48,0x8b,0xd9, 0x0f,0xb6,0x49,0x0b, 0x8d,0x41,0xfc};
    static const uint8_t sig_mp_mods_ctx[] = {0x4c,0x89,0x4c,0x24,0x20, 0x4c,0x89,0x44,0x24,0x18, 0x48,0x89,0x4c,0x24,0x08};
    static const uint8_t sig_econ_rst[] = {0x48,0x89,0x4c,0x24,0x08, 0x55, 0x53, 0x56, 0x57, 0x41,0x54, 0x41,0x55, 0x41,0x56, 0x41,0x57};
    static const uint8_t sig_unit_lkp[] = {0x40,0x56, 0x48,0x81,0xec,0x90,0x00,0x00,0x00, 0x48,0x8d,0x44,0x24,0x40};
    static const uint8_t sig_zipfs[]    = {0x89,0x54,0x24,0x10, 0x48,0x89,0x4c,0x24,0x08, 0x55, 0x41,0x55, 0x41,0x56};
    static const uint8_t sig_map_sectors[] = {0x48,0x89,0x5c,0x24,0x08, 0x4c,0x89,0x4c,0x24,0x20, 0x44,0x89,0x44,0x24,0x18};
    static const uint8_t sig_sector_one[]  = {0x48,0x89,0x5c,0x24,0x18, 0x48,0x89,0x74,0x24,0x20, 0x55, 0x57, 0x41,0x56};
    static const uint8_t sig_sector_merge[]= {0x4c,0x89,0x4c,0x24,0x20, 0x4c,0x89,0x44,0x24,0x18, 0x48,0x89,0x54,0x24,0x10};
    static const uint8_t sig_stub_alloc[]  = {0x48,0x89,0x6c,0x24,0x18, 0x56, 0x48,0x83,0xec,0x20, 0x49,0x8b,0xe8, 0x48,0x8b,0xf2};
    static const uint8_t sig_node_alloc[]  = {0x48,0x89,0x5c,0x24,0x08, 0x57, 0x48,0x83,0xec,0x20, 0x48,0x8d,0x0d,0xd7,0xc9,0x21,0x03};
    static const uint8_t sig_file_read[]   = {0x48,0x89,0x5c,0x24,0x10, 0x48,0x89,0x6c,0x24,0x18, 0x56, 0x57, 0x41,0x57};
    static const uint8_t sig_prism_qsort[] = {0x48,0x83,0xfa,0x02, 0x0f,0x82,0x7a,0x03,0x00,0x00, 0x48,0x8b,0xc4, 0x56, 0x41,0x54};
    static const uint8_t sig_routedata[]   = {0x48,0x89,0x54,0x24,0x10, 0x48,0x89,0x4c,0x24,0x08, 0x55, 0x41,0x55, 0x48,0x8d,0xac,0x24,0x38,0xfb,0xff,0xff};
    static const uint8_t sig_routetask[]   = {0x48,0x89,0x5c,0x24,0x08, 0x48,0x89,0x6c,0x24,0x10, 0x48,0x89,0x74,0x24,0x18};
    static const uint8_t sig_find_attr[]   = {0x48,0x89,0x5c,0x24,0x08, 0x48,0x8b,0xda, 0x4c,0x8b,0xd1, 0x48,0x85,0xc9};
    static const uint8_t sig_sii_read[]    = {0x48,0x89,0x5c,0x24,0x10, 0x48,0x89,0x6c,0x24,0x18, 0x56, 0x57, 0x41,0x54};
    static const uint8_t sig_sii_include[] = {0x40,0x53, 0x56, 0x57, 0x48,0x81,0xec,0x80,0x00,0x00,0x00, 0x4c,0x8b,0x0a};
    static const uint8_t sig_sii_fixup[]   = {0x40,0x53, 0x55, 0x56, 0x57, 0x41,0x54, 0x41,0x56, 0x48,0x83,0xec,0x28, 0x48,0x8b,0xe9};
    static const uint8_t sig_sii_fix_lnk[] = {0x40,0x55, 0x56, 0x57, 0x41,0x57, 0x48,0x8b,0xec, 0x48,0x83,0xec,0x48, 0x48,0x8b,0xb9,0xc0,0x00,0x00,0x00};
    static const uint8_t sig_garage_fin[]  = {0x48,0x89,0x5c,0x24,0x10, 0x48,0x89,0x6c,0x24,0x18, 0x48,0x89,0x74,0x24,0x20};
    static const uint8_t sig_link_cities[] = {0x48,0x89,0x5c,0x24,0x10, 0x48,0x89,0x4c,0x24,0x08, 0x55, 0x56, 0x57, 0x41,0x54};
    static const uint8_t sig_collect_pf[]  = {0x48,0x89,0x5c,0x24,0x08, 0x48,0x89,0x74,0x24,0x18, 0x48,0x89,0x7c,0x24,0x20};
    static const uint8_t sig_sii_lexer[]   = {0x48,0x89,0x5c,0x24,0x08, 0x55, 0x56, 0x57, 0x41,0x54, 0x41,0x55, 0x41,0x56, 0x41,0x57};
    static const uint8_t sig_road_build[]  = {0x4c,0x89,0x4c,0x24,0x20, 0x89,0x54,0x24,0x10, 0x48,0x89,0x4c,0x24,0x08, 0x55};
    static const uint8_t sig_mp_sstart[]   = {0x40,0x53, 0x48,0x83,0xec,0x60, 0x48,0x89,0x6c,0x24,0x58, 0x48,0x89,0x7c,0x24,0x48};
    static const uint8_t sig_e_4ab6d0[]    = {0x48,0x89,0x5c,0x24,0x10, 0x48,0x89,0x6c,0x24,0x18, 0x56, 0x57, 0x41,0x54, 0x41,0x55};
    static const uint8_t sig_coll_tgts[]   = {0x48,0x89,0x5c,0x24,0x10, 0x4c,0x89,0x44,0x24,0x18, 0x48,0x89,0x4c,0x24,0x08};

    int ok_count = 0;
    if (g_hook_fileopen.install(base, RVA_FILE_OPEN, sig_fileopen, sizeof(sig_fileopen), 15, reinterpret_cast<void*>(&detour_file_open))) ++ok_count;
    if (g_hook_intern.install(base, RVA_NAVCOST_INTERN, sig_intern, sizeof(sig_intern), 15, reinterpret_cast<void*>(&detour_navcost_intern))) ++ok_count;
    if (g_hook_sort.install(base, RVA_NAVCOST_SORTREMAP, sig_sort, sizeof(sig_sort), 20, reinterpret_cast<void*>(&detour_navcost_sortremap))) ++ok_count;
    if (g_hook_navpath.install(base, RVA_NAVCACHE_PATH, sig_navpath, sizeof(sig_navpath), 17, reinterpret_cast<void*>(&detour_navcache_path))) ++ok_count;
    if (g_hook_navhash.install(base, RVA_NAVCACHE_HASH, sig_navhash, sizeof(sig_navhash), 15, reinterpret_cast<void*>(&detour_navcache_hash))) ++ok_count;
    if (g_hook_navload.install(base, RVA_NAVCACHE_LOAD, sig_navload, sizeof(sig_navload), 15, reinterpret_cast<void*>(&detour_navcache_load))) ++ok_count;
    if (g_hook_navclear.install(base, RVA_NAVCACHE_CLEAR_ENTITIES, sig_navclear, sizeof(sig_navclear), 14, reinterpret_cast<void*>(&detour_navcache_clear_entities))) ++ok_count;
    if (g_hook_navgen.install(base, RVA_NAVCACHE_GENERATE, sig_navgen, sizeof(sig_navgen), 16, reinterpret_cast<void*>(&detour_navcache_generate))) ++ok_count;
    if (g_hook_cargo.install(base, RVA_CARGO_ASSIGN, sig_cargo, sizeof(sig_cargo), 21, reinterpret_cast<void*>(&detour_cargo_assign))) ++ok_count;
    if (g_hook_compnav.install(base, RVA_COMPANY_NAV_LOAD, sig_entnav, sizeof(sig_entnav), 15, reinterpret_cast<void*>(&detour_company_nav_load))) ++ok_count;
    if (g_hook_ferrynav.install(base, RVA_FERRY_NAV_LOAD, sig_entnav, sizeof(sig_entnav), 15, reinterpret_cast<void*>(&detour_ferry_nav_load))) ++ok_count;
    if (g_hook_modhash.install(base, RVA_MODHASH_TICK, sig_modhash, sizeof(sig_modhash), 15, reinterpret_cast<void*>(&detour_modhash_tick))) ++ok_count;
    if (g_hook_modhash_finish.install(base, RVA_MODHASH_FINISH, sig_modfin, sizeof(sig_modfin), 16, reinterpret_cast<void*>(&detour_modhash_finish))) ++ok_count;
    if (g_hook_navtask_ctor.install(base, RVA_NAVGENTASK_CTOR, sig_navtask, sizeof(sig_navtask), 18, reinterpret_cast<void*>(&detour_navgentask_ctor))) ++ok_count;
    if (g_hook_dijkstra_run.install(base, RVA_DIJKSTRA_RUN, sig_dijkstra, sizeof(sig_dijkstra), 17, reinterpret_cast<void*>(&detour_dijkstra_run))) ++ok_count;
    if (g_hook_mp_client_upd.install(base, RVA_MP_CLIENT_UPDATE, sig_mp_cli, sizeof(sig_mp_cli), 14, reinterpret_cast<void*>(&detour_mp_client_update))) ++ok_count;
    if (g_hook_mp_sess_close.install(base, RVA_MP_SESSION_CLOSE, sig_mp_close, sizeof(sig_mp_close), 16, reinterpret_cast<void*>(&detour_mp_session_close))) ++ok_count;
    if (g_hook_mp_create_mods_ctx.install(base, RVA_MP_CREATE_MODS_CTX, sig_mp_mods_ctx, sizeof(sig_mp_mods_ctx), 15, reinterpret_cast<void*>(&detour_mp_create_mods_ctx))) ++ok_count;
    if (g_hook_econ_reset.install(base, RVA_ECONOMY_RESET, sig_econ_rst, sizeof(sig_econ_rst), 17, reinterpret_cast<void*>(&detour_economy_reset))) ++ok_count;
    if (g_hook_unit_lookup.install(base, RVA_UNIT_REG_LOOKUP, sig_unit_lkp, sizeof(sig_unit_lkp), 14, reinterpret_cast<void*>(&detour_unit_lookup))) ++ok_count;
    if (g_hook_zipfs_init.install(base, RVA_ZIPFS_INIT, sig_zipfs, sizeof(sig_zipfs), 14, reinterpret_cast<void*>(&detour_zipfs_init))) ++ok_count;
    if (g_hook_map_sectors.install(base, RVA_MAP_SECTOR_LOAD, sig_map_sectors, sizeof(sig_map_sectors), 15, reinterpret_cast<void*>(&detour_map_sector_load))) ++ok_count;
    if (g_hook_sector_one.install(base, RVA_MAP_SECTOR_ONE, sig_sector_one, sizeof(sig_sector_one), 14, reinterpret_cast<void*>(&detour_sector_load_one))) ++ok_count;
    if (g_hook_sector_merge.install(base, RVA_MAP_SECTOR_MERGE, sig_sector_merge, sizeof(sig_sector_merge), 15, reinterpret_cast<void*>(&detour_map_sector_merge))) ++ok_count;
    if (g_hook_stub_alloc.install(base, RVA_STUB_POOL_ALLOC, sig_stub_alloc, sizeof(sig_stub_alloc), 16, reinterpret_cast<void*>(&detour_stub_alloc))) ++ok_count;
    if (g_hook_node_alloc.install(base, RVA_NODE_POOL_ALLOC, sig_node_alloc, sizeof(sig_node_alloc), 17, reinterpret_cast<void*>(&detour_node_alloc))) ++ok_count;
    if (g_hook_file_read.install(base, RVA_FILE_READ, sig_file_read, sizeof(sig_file_read), 14, reinterpret_cast<void*>(&detour_file_read))) {
        g_file_read = g_hook_file_read.orig<fn_file_read_t>();
        ++ok_count;
    }
    if (g_hook_prism_qsort.install(base, RVA_PRISM_QSORT, sig_prism_qsort, sizeof(sig_prism_qsort), 16, reinterpret_cast<void*>(&detour_prism_qsort), 10)) ++ok_count;
    if (g_hook_routedata.install(base, RVA_ROUTEDATA_GEN, sig_routedata, sizeof(sig_routedata), 21, reinterpret_cast<void*>(&detour_routedata_gen))) ++ok_count;
    if (g_hook_routetask.install(base, RVA_ROUTETASK_CTOR, sig_routetask, sizeof(sig_routetask), 15, reinterpret_cast<void*>(&detour_routetask_ctor))) ++ok_count;
    if (g_hook_find_attr.install(base, RVA_FIND_ATTR_BY_NAME, sig_find_attr, sizeof(sig_find_attr), 14, reinterpret_cast<void*>(&detour_find_attr_by_name))) ++ok_count;
    if (g_hook_sii_read.install(base, RVA_SII_READ_FILE, sig_sii_read, sizeof(sig_sii_read), 14, reinterpret_cast<void*>(&detour_sii_read_file))) ++ok_count;
    if (g_hook_sii_include.install(base, RVA_SII_INCLUDE, sig_sii_include, sizeof(sig_sii_include), 14, reinterpret_cast<void*>(&detour_sii_include))) ++ok_count;
    if (g_hook_sii_fixup.install(base, RVA_SII_FIXUP, sig_sii_fixup, sizeof(sig_sii_fixup), 16, reinterpret_cast<void*>(&detour_sii_fixup))) ++ok_count;
    if (g_hook_sii_fixup_lnk.install(base, RVA_SII_FIXUP_LINKS, sig_sii_fix_lnk, sizeof(sig_sii_fix_lnk), 20, reinterpret_cast<void*>(&detour_sii_fixup_links))) ++ok_count;
    if (g_hook_garage_finish.install(base, RVA_GARAGE_FINISH, sig_garage_fin, sizeof(sig_garage_fin), 15, reinterpret_cast<void*>(&detour_garage_finish))) ++ok_count;
    if (g_hook_link_cities.install(base, RVA_LINK_CITIES, sig_link_cities, sizeof(sig_link_cities), 15, reinterpret_cast<void*>(&detour_link_cities))) ++ok_count;
    if (g_hook_collect_pref1.install(base, RVA_COLLECT_PREFABS1, sig_collect_pf, sizeof(sig_collect_pf), 15, reinterpret_cast<void*>(&detour_collect_prefabs1))) ++ok_count;
    if (g_hook_collect_pref2.install(base, RVA_COLLECT_PREFABS2, sig_collect_pf, sizeof(sig_collect_pf), 15, reinterpret_cast<void*>(&detour_collect_prefabs2))) ++ok_count;
    if (g_hook_sii_lexer.install(base, RVA_SII_FLEX_LEXER, sig_sii_lexer, sizeof(sig_sii_lexer), 16, reinterpret_cast<void*>(&detour_sii_lexer))) ++ok_count;
    if (g_hook_road_build.install(base, RVA_ROAD_GRAPH_BUILD, sig_road_build, sizeof(sig_road_build), 15, reinterpret_cast<void*>(&detour_road_graph_build))) ++ok_count;
    if (g_hook_mp_sess_start.install(base, RVA_MP_SESSION_STARTED, sig_mp_sstart, sizeof(sig_mp_sstart), 16, reinterpret_cast<void*>(&detour_mp_session_started))) ++ok_count;
    if (g_hook_econ_4ab6d0.install(base, RVA_ECON_4AB6D0, sig_e_4ab6d0, sizeof(sig_e_4ab6d0), 16, reinterpret_cast<void*>(&detour_econ_4ab6d0))) ++ok_count;
    if (g_hook_collect_tgts.install(base, RVA_COLLECT_TARGETS, sig_coll_tgts, sizeof(sig_coll_tgts), 15, reinterpret_cast<void*>(&detour_collect_valid_targets))) ++ok_count;

    static const uint8_t sig_route_cap[] = {0x48, 0x83, 0x7d, 0x58, 0x0a};
    uint8_t* route_cap_site = reinterpret_cast<uint8_t*>(base + RVA_ROUTEDATA_CAP_CMP);
    if (std::memcmp(route_cap_site, sig_route_cap, sizeof(sig_route_cap)) == 0) {
        DWORD old_prot = 0;
        if (VirtualProtect(route_cap_site + 4, 1, PAGE_EXECUTE_READWRITE, &old_prot)) {
            g_route_cap_addr = route_cap_site + 4;
            g_route_cap_orig = *g_route_cap_addr;
            *g_route_cap_addr = 0x1F;
            DWORD dummy = 0;
            VirtualProtect(route_cap_site + 4, 1, old_prot, &dummy);
            FlushInstructionCache(GetCurrentProcess(), route_cap_site + 4, 1);
            g_route_cap_patched = true;
            ++ok_count;
        }
    } else {
        log_msg(SCS_LOG_TYPE_warning, "Signature mismatch for RouteDataGen worker cap at RVA 0x%llx - skipped.",
                static_cast<unsigned long long>(RVA_ROUTEDATA_CAP_CMP));
    }

    static const uint8_t sig_cli_to[] = {0x48, 0x81, 0xf9, 0xc0, 0xe1, 0xe4, 0x00};
    uint8_t* cli_to_site = reinterpret_cast<uint8_t*>(base + RVA_MP_CLIENT_TIMEOUT);
    if (std::memcmp(cli_to_site, sig_cli_to, sizeof(sig_cli_to)) == 0) {
        DWORD old_prot = 0;
        if (VirtualProtect(cli_to_site + 3, 4, PAGE_EXECUTE_READWRITE, &old_prot)) {
            g_mp_client_to_addr = cli_to_site + 3;
            std::memcpy(&g_mp_client_to_orig, g_mp_client_to_addr, 4);
            const uint32_t new_us = 120000000u;
            std::memcpy(g_mp_client_to_addr, &new_us, 4);
            DWORD dummy = 0;
            VirtualProtect(cli_to_site + 3, 4, old_prot, &dummy);
            FlushInstructionCache(GetCurrentProcess(), cli_to_site + 3, 4);
            g_mp_client_to_patched = true;
            ++ok_count;
        }
    } else {
        log_msg(SCS_LOG_TYPE_warning, "Signature mismatch for Convoy client timeout at RVA 0x%llx - skipped.",
                static_cast<unsigned long long>(RVA_MP_CLIENT_TIMEOUT));
    }

    static const uint8_t sig_host_to[] = {0x48, 0x3d, 0x00, 0x5a, 0x62, 0x02};
    uint8_t* host_to_site = reinterpret_cast<uint8_t*>(base + RVA_MP_HOST_TIMEOUT);
    if (std::memcmp(host_to_site, sig_host_to, sizeof(sig_host_to)) == 0) {
        DWORD old_prot = 0;
        if (VirtualProtect(host_to_site + 2, 4, PAGE_EXECUTE_READWRITE, &old_prot)) {
            g_mp_host_to_addr = host_to_site + 2;
            std::memcpy(&g_mp_host_to_orig, g_mp_host_to_addr, 4);
            const uint32_t new_us = 120000000u;
            std::memcpy(g_mp_host_to_addr, &new_us, 4);
            DWORD dummy = 0;
            VirtualProtect(host_to_site + 2, 4, old_prot, &dummy);
            FlushInstructionCache(GetCurrentProcess(), host_to_site + 2, 4);
            g_mp_host_to_patched = true;
            ++ok_count;
        }
    } else {
        log_msg(SCS_LOG_TYPE_warning, "Signature mismatch for Convoy host timeout at RVA 0x%llx - skipped.",
                static_cast<unsigned long long>(RVA_MP_HOST_TIMEOUT));
    }

    static const uint8_t sig_cap[] = {0x48, 0x83, 0xbd, 0x18, 0x01, 0x00, 0x00, 0x0a};
    uint8_t* cap_site = reinterpret_cast<uint8_t*>(base + RVA_NAVCACHE_CAP_CMP);
    if (std::memcmp(cap_site, sig_cap, sizeof(sig_cap)) == 0) {
        DWORD old_prot = 0;
        if (VirtualProtect(cap_site + 7, 1, PAGE_EXECUTE_READWRITE, &old_prot)) {
            g_cap_patch_addr = cap_site + 7;
            g_cap_orig_byte = *g_cap_patch_addr;
            *g_cap_patch_addr = 0x1F;
            DWORD dummy = 0;
            VirtualProtect(cap_site + 7, 1, old_prot, &dummy);
            FlushInstructionCache(GetCurrentProcess(), cap_site + 7, 1);
            g_cap_patched = true;
            ++ok_count;
        }
    } else {
        log_msg(SCS_LOG_TYPE_warning, "Signature mismatch for NavGen worker cap at RVA 0x%llx - skipped.",
                static_cast<unsigned long long>(RVA_NAVCACHE_CAP_CMP));
    }

    static const uint8_t sig_convoy_init[] = {0x80, 0x3d, 0x18, 0xb4, 0xd2, 0x01, 0x00};
    const uint8_t* convoy_init_chk = reinterpret_cast<const uint8_t*>(base + RVA_CONVOY_INIT_CHK);
    if (std::memcmp(convoy_init_chk, sig_convoy_init, sizeof(sig_convoy_init)) == 0) {
        *reinterpret_cast<uint8_t*>(base + RVA_CONVOY_INIT_FLAG) = 0;
        log_msg(SCS_LOG_TYPE_message, "ConvoyInitNotice: disabled first-time online-play popup (DAT_14273ddef=0)");
        ++ok_count;
    } else {
        log_msg(SCS_LOG_TYPE_warning, "Signature mismatch for Convoy init notice check at RVA 0x%llx - skipped.",
                static_cast<unsigned long long>(RVA_CONVOY_INIT_CHK));
    }

    log_msg(SCS_LOG_TYPE_message, "Active optimizations installed: %d / 49", ok_count);
}

void uninstall_all_optimizations() {
    g_hook_collect_tgts.uninstall();
    g_hook_econ_4ab6d0.uninstall();
    g_hook_mp_sess_start.uninstall();
    g_hook_road_build.uninstall();
    g_hook_sii_lexer.uninstall();
    g_hook_collect_pref2.uninstall();
    g_hook_collect_pref1.uninstall();
    g_hook_link_cities.uninstall();
    g_hook_garage_finish.uninstall();
    flush_and_log_sii_stats("Shutdown");
    g_hook_sii_fixup_lnk.uninstall();
    g_hook_sii_fixup.uninstall();
    g_hook_sii_include.uninstall();
    g_hook_sii_read.uninstall();
    g_hook_find_attr.uninstall();
    g_attr_cache_epoch.fetch_add(1, std::memory_order_release);
    {
        AcquireSRWLockExclusive(&g_attr_tbl_lock);
        g_attr_tables.clear();
        ReleaseSRWLockExclusive(&g_attr_tbl_lock);
    }
    {
        std::lock_guard<std::mutex> lock(g_def_text_mutex);
        g_def_text_map.clear();
        g_def_text_blob.clear();
        g_def_text_blob.shrink_to_fit();
        g_def_text_has_digest = false;
        g_def_text_dirty = false;
    }
    const uint64_t ul_tot  = g_unit_lookup_total.load(std::memory_order_relaxed);
    const uint64_t ul_mru  = g_unit_lookup_mru_hits.load(std::memory_order_relaxed);
    const uint64_t ul_scan = g_unit_lookup_scan_hits.load(std::memory_order_relaxed);
    const uint64_t ul_nf   = g_unit_lookup_not_found.load(std::memory_order_relaxed);
    if (ul_tot > 0) {
        log_msg(SCS_LOG_TYPE_message,
                "FastUnitRegistryLookup stats: %llu / %llu MRU O(1) hits (%.1f%%), scan_hits=%llu, not_found=%llu",
                static_cast<unsigned long long>(ul_mru),
                static_cast<unsigned long long>(ul_tot),
                100.0 * static_cast<double>(ul_mru) / static_cast<double>(ul_tot),
                static_cast<unsigned long long>(ul_scan),
                static_cast<unsigned long long>(ul_nf));
    }
    if (g_route_cap_patched && g_route_cap_addr) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_route_cap_addr, 1, PAGE_EXECUTE_READWRITE, &old_prot)) {
            *g_route_cap_addr = g_route_cap_orig;
            DWORD dummy = 0;
            VirtualProtect(g_route_cap_addr, 1, old_prot, &dummy);
            FlushInstructionCache(GetCurrentProcess(), g_route_cap_addr, 1);
        }
        g_route_cap_patched = false;
    }
    g_hook_routetask.uninstall();
    g_hook_routedata.uninstall();
    g_hook_prism_qsort.uninstall();
    g_hook_file_read.uninstall();
    g_in_parallel_sector_parse.store(false, std::memory_order_release);
    g_hook_node_alloc.uninstall();
    g_hook_stub_alloc.uninstall();
    g_hook_sector_merge.uninstall();
    g_hook_sector_one.uninstall();
    g_hook_map_sectors.uninstall();
    g_sector_preparsed_active.store(false, std::memory_order_release);
    g_sector_preparsed_results.clear();
    g_sector_prefetch_active.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(g_sector_prefetch_mutex);
        g_sector_prefetch_map.clear();
    }
    g_hook_zipfs_init.uninstall();
    g_hook_unit_lookup.uninstall();
    clear_road_csr_cache();
    g_prewarm_modhash.shutdown();
    g_async_modhash.shutdown();
    g_hook_econ_reset.uninstall();
    if (g_mp_host_to_patched && g_mp_host_to_addr) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_mp_host_to_addr, 4, PAGE_EXECUTE_READWRITE, &old_prot)) {
            std::memcpy(g_mp_host_to_addr, &g_mp_host_to_orig, 4);
            DWORD dummy = 0;
            VirtualProtect(g_mp_host_to_addr, 4, old_prot, &dummy);
            FlushInstructionCache(GetCurrentProcess(), g_mp_host_to_addr, 4);
        }
        g_mp_host_to_patched = false;
    }
    if (g_mp_client_to_patched && g_mp_client_to_addr) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_mp_client_to_addr, 4, PAGE_EXECUTE_READWRITE, &old_prot)) {
            std::memcpy(g_mp_client_to_addr, &g_mp_client_to_orig, 4);
            DWORD dummy = 0;
            VirtualProtect(g_mp_client_to_addr, 4, old_prot, &dummy);
            FlushInstructionCache(GetCurrentProcess(), g_mp_client_to_addr, 4);
        }
        g_mp_client_to_patched = false;
    }
    g_hook_mp_create_mods_ctx.uninstall();
    {
        std::lock_guard<std::mutex> lock(g_modhash_sync_mutex);
        g_modhash_sync_attempted.clear();
    }
    g_hook_mp_sess_close.uninstall();
    g_hook_mp_client_upd.uninstall();
    g_fast_nav_pool.shutdown();
    g_hook_dijkstra_run.uninstall();
    g_hook_navtask_ctor.uninstall();
    g_hook_modhash_finish.uninstall();
    g_hook_modhash.uninstall();
    g_hook_ferrynav.uninstall();
    g_hook_compnav.uninstall();
    g_hook_cargo.uninstall();
    g_hook_navgen.uninstall();
    g_hook_navclear.uninstall();
    g_hook_navload.uninstall();
    g_hook_navhash.uninstall();
    g_hook_navpath.uninstall();
    g_hook_sort.uninstall();
    g_hook_intern.uninstall();
    g_hook_fileopen.uninstall();

    {
        std::lock_guard<std::mutex> lock(g_static_hash_mutex);
        g_static_map_hash.valid = false;
    }

    {
        std::lock_guard<std::mutex> lock(g_ram_mutex);
        for (auto& s : g_ram_slots) {
            s.path[0] = '\0';
            s.data.clear();
            s.data.shrink_to_fit();
            s.has_static_digest = false;
            s.use_tick = 0;
        }
    }

    if (g_cap_patched && g_cap_patch_addr) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_cap_patch_addr, 1, PAGE_EXECUTE_READWRITE, &old_prot)) {
            *g_cap_patch_addr = g_cap_orig_byte;
            DWORD dummy = 0;
            VirtualProtect(g_cap_patch_addr, 1, old_prot, &dummy);
            FlushInstructionCache(GetCurrentProcess(), g_cap_patch_addr, 1);
        }
        g_cap_patched = false;
    }
    g_intern_cache.reset();
}

}

using namespace ets2opt;

extern "C" {

__declspec(dllexport) uint32_t scs_telemetry_sdk_version(void) {
    return 0x00010001;
}

__declspec(dllexport) uint32_t scs_sdk_support_newest_game_version(void) {
    return 1;
}

__declspec(dllexport) scs_result_t scs_telemetry_init(const uint32_t version, const void* const params) {
    (void)version;
    if (params) {
        const auto* init_params = static_cast<const scs_telemetry_init_params_v100_t*>(params);
        g_scs_log = init_params->common.log;
    }

    char dll_path[MAX_PATH]{};
    HMODULE hm = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(&scs_telemetry_init), &hm)) {
        GetModuleFileNameA(hm, dll_path, MAX_PATH);
        char* slash = std::strrchr(dll_path, '\\');
        if (slash) {
            std::snprintf(slash + 1, MAX_PATH - static_cast<size_t>(slash + 1 - dll_path),
                          "ETS2-Optimizer.log");
            g_log_file = std::fopen(dll_path, "w");
            std::snprintf(slash + 1, MAX_PATH - static_cast<size_t>(slash + 1 - dll_path),
                          "ETS2ModHashCache.bin");
            std::snprintf(g_modhash_cache_path, sizeof(g_modhash_cache_path), "%s", dll_path);
            std::snprintf(slash + 1, MAX_PATH - static_cast<size_t>(slash + 1 - dll_path),
                          "ETS2CargoAssignCache.bin");
            std::snprintf(g_cargo_cache_path, sizeof(g_cargo_cache_path), "%s", dll_path);
            std::snprintf(slash + 1, MAX_PATH - static_cast<size_t>(slash + 1 - dll_path),
                          "ETS2StaticMapHashCache.bin");
            std::snprintf(g_static_hash_cache_path, sizeof(g_static_hash_cache_path), "%s", dll_path);
            std::snprintf(slash + 1, MAX_PATH - static_cast<size_t>(slash + 1 - dll_path),
                          "ETS2ZipHdrCache.bin");
            std::snprintf(g_zip_hdr_cache_path, sizeof(g_zip_hdr_cache_path), "%s", dll_path);
            std::snprintf(slash + 1, MAX_PATH - static_cast<size_t>(slash + 1 - dll_path),
                          "ETS2DefTextCache.bin");
            std::snprintf(g_def_text_cache_path, sizeof(g_def_text_cache_path), "%s", dll_path);
        }
    }

    load_modhash_disk_cache();
    load_zip_hdr_cache();
    install_all_optimizations();
    return SCS_RESULT_ok;
}

__declspec(dllexport) void scs_telemetry_shutdown(void) {
    log_msg(SCS_LOG_TYPE_message, "Shutting down and restoring original hooks.");
    uninstall_all_optimizations();
    if (g_log_file) {
        std::fclose(g_log_file);
        g_log_file = nullptr;
    }
    g_scs_log = nullptr;
}

}
