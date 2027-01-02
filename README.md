# ETS2-Optimizer (v1.0)

Native x64 C++20 performance & reliability plugin for **Euro Truck Simulator 2** (`1.62.4.2` Steam x64), auto-loaded by ETS2's official SCS Telemetry SDK v1.01 plugin loader from:

`bin\win_x64\plugins\ETS2-Optimizer.dll`

Zero external runtime dependencies (statically linked C/C++ runtime + standard Windows `kernel32.dll` / `bcrypt.dll`).

> **Download:** [**Latest Release**](https://github.com/buggy418/ETS2-Optimizer/releases/latest)

---

## Quick Guide

### What does this plugin actually do?
If you play ETS2 with big map mods (like ProMods, RoExtended, RusMap, etc.) or host Convoy sessions, the game normally wastes a lot of time re-doing the same heavy calculations over and over. This plugin fixes that automatically in the background:

- **~1-second save loading:** Cuts in-game save jumps from **~90 s** down to **< 1 s**.
- **Much faster game startup:** Cuts main menu → in-game mega-map loading from **~1m 44s** down to **~7.9 s** (and **~15.6 s** on the very first run) by caching mod/definition data and parallelizing map loading across CPU cores.
- **Instant Convoy hosting & browsing:** Drops *"Preparing modifications (0/x)"* from **1–2 minutes** to **< 10 ms**, cuts the Convoy session startup freeze in half, skips the first-time *"Online Play"* popup, and fixes the vanilla *"could not join session"* bug on modded Convoys (where you previously had to host your own session first before joining a friend).
- **75× faster map rebuilds:** When a map mod or DLC updates, navigation cache rebuilds finish in **~1.2 s** instead of **~90 s** using all CPU cores.
- **No Convoy disconnects on save load:** Prevents timeouts when loading saves in Convoy (`g_convoy_allow_load 1`).
- **No random cancelled jobs:** Stops false-positive *"Game change detected"* economy resets when you haven't changed any mods or DLCs.

---

## Video Comparisons (54-Mod Mega-Map Profile)

### Main Menu → In-Game Menu
https://github.com/user-attachments/assets/bc963439-4a9a-4c69-871f-687f6ae647ea

### In-Game Save Load
https://github.com/user-attachments/assets/68e34496-f5e9-46bc-b0c2-9b88d59cf0a9

### Convoy Session Host
https://github.com/user-attachments/assets/b1e6ad0e-73ed-417b-bc21-f55b4a11dbc5



---

## Verified Live Benchmarks (54-Mod Mega-Map Profile)

| Scenario | Stock (Unpatched) | With v1.0 | Speedup |
| :--- | ---: | ---: | ---: |
| **In-game save jumps (exact / different ferry set)** | ~88-90 s | **0.73-0.95 s** | **~95× faster** |
| **Cold `NavCacheGenerate` (no cache / map mod update)** | ~88-90 s | **1.19 s** *(exact `unique=2870`)* | **~75× faster** |
| **Cold-boot `CompanyCargoAssignment` (796 companies / 82k links)** | 4,886 ms | **6.8-8.1 ms** | **~600-700× faster** |
| **Cold-boot `NavCacheHash` (static road graph)** | ~500-650 ms | **6.5-7.7 ms** *(0.00 ms in-game)* | **~75× faster** |
| **Cold-boot `NavCacheLoad` (152 MB `.navcache`)** | 2,645 ms | **179-222 ms** | **~12-15× faster** |
| **Cold-boot `MapSectorLoad` (1,904 `.base` sectors, 350 MB)** | ~3,850 ms | **1,264-1,352 ms** | **~3.0× faster** |
| **Cold-boot `/def/` load (`DefTextCache` + `FastSiiLexer` 15.3M tokens)** | ~3,440 ms | **~1,860 ms** *(I/O `27.4 ms`)* | **~1.85× faster** |
| **Cold-boot `Collecting prefab descriptors` (14,777 `.ppd` files)** | ~432 ms | **154 ms** *(8 threads)* | **2.8× faster** |
| **Cold-boot `RoadGraphBuild` (526k node pairs, 1.55M edges)** | ~556 ms | **215 ms** *(8 threads)* | **2.6× faster** |
| **Cold-boot `Garage update` (975k items, 1.37M nodes)** | ~586 ms | **147 ms** *(items+nodes 27 ms)* | **4.0× faster** |
| **Convoy mod prep & direct join (54 mods, repeat launch)** | ~60-120 s | **0.8-7.3 ms** *(13 s cold, 8 threads)* | **>10,000× faster** |
| **Convoy session start & Freight Market regen (4,217 companies)** | 3,286 ms | **1,412 ms** *(`collect_targets` 198 ms)* | **2.3× faster** |

---

## Installation (Takes 30 Seconds)

1. Download **`ETS2-Optimizer.dll`** from the [**Latest Release**](https://github.com/buggy418/ETS2-Optimizer/releases/latest).
2. Open Steam, right-click **Euro Truck Simulator 2** → **Manage** → **Browse local files**.
3. Open **`bin`** → **`win_x64`** → **`plugins`** *(if there is no `plugins` folder, create one)*.
4. Copy **`ETS2-Optimizer.dll`** into the `plugins` folder.
   - *(Optional, if you want to load saves while in a Convoy)* Open `Documents\Euro Truck Simulator 2\config.cfg` in Notepad, find `g_convoy_allow_load`, and change `"0"` to `"1"`.
5. Launch the game. ETS2 will show a normal popup saying *"Requesting to use advanced SDK features"* - click **OK**.
6. **To remove it anytime:** Just delete `ETS2-Optimizer.dll` (and the `ETS2*.bin` / `.log` files next to it).

### Why is the FIRST launch longer?
- **The very first time you load your profile will take longer - this is completely normal!**
- On that first run, the plugin builds small cache files (`ETS2*.bin` and a `.navcache` file) for your exact mods and DLCs.
- **Every launch, save load, and Convoy host after that** reuses those caches and will be blazing fast.
- If you later add, remove, or update a map mod or DLC, the plugin detects the change automatically and rebuilds the cache once for your new setup.

---

<details>
<summary><strong>Technical Deep Dive - What It Optimizes (49 Active Hooks &amp; Patches)</strong></summary>

## What It Optimizes (49 Active Hooks & Patches)

### 1. Instant Save-to-Save Jumping (`< 1 s`)
- **Pure Static-Map `.navcache` Keying (`RVA 0x009391c0`, `0x009394d0`):** Keys `.navcache` strictly on `game version + static road graph + static route data` (`_<hash>.navcache`) and caches the static-map SHA-256 in RAM (`0.00 ms` on in-game jumps). All saves on the same DLCs & map mods share one cache; rebuilds only happen when a DLC, map mod, load order, or game version changes.
- **Same-Static-Map Delta Fallback (`RVA 0x009395c0`, `0x0079ed20`):** When two saves on the same map differ slightly in active companies/ferries, safely flushes deferred refcounts before rollback and loads all matching edges directly from RAM while filtering removed UIDs (`DELTA-HIT` in ~280 ms instead of a 90 s rebuild).
- **2-Slot RAM LRU + Bulk `mem_file_t` (`RVA 0x00114b60`):** Bulk-reads the 152 MB `.navcache` in one shot (~45-55 ms) and serves subsequent jumps from RAM with **0 ms disk I/O**.
- **Bulk-Read + $O(1)$ UID Hash Table (`RVA 0x00a9a0f0`, `0x00a9abb0`):** Replaces ~40M virtual reads, ~160M binary-search calls, and ~40M redundant atomic refcounts during company/ferry nav loading (2,005 ms → ~134 ms).

### 2. Fast Cold `NavCacheGenerate` (~1.19 s vs ~90 s)
- **All-Core `NavGenWorkerPool` (`RVA 0x00a98470`) + Worker Cap Lift (`RVA 0x0079f450`):** Replaces ETS2's 6-thread pool with all hardware threads and raises the in-flight task cap from `10 → 31`.
- **Reachable-Core BFS + Two-Phase Flat-Pool Directed Contraction + 32-Bit Radix Heap + $O(1)$ Tree-DP Collector (`RVA 0x004ce9c0`):** Prunes unreachable/dead-end subgraphs via forward+reverse BFS from all terminals, deduplicates parallel edges, and runs two-phase cascading directed vertex contraction on a zero-allocation flat doubly-linked edge pool (`1.05M → 20.4k` nodes / **51.7× smaller** for companies; `1.05M → 10.3k` nodes / **101.9× smaller** for ferries), fitting the entire Dijkstra working set (~80 KB) inside each core's L1/L2 cache with a zero-alloc 2-pass 8-bit LSD radix sort for output edges while leaving live in-game GPS routing untouched.
- **$O(1)$ `NavCost` Interning (`RVA 0x00a98fe0`) & $O(N \log N)$ Sort Remap (`RVA 0x00a99070`):** Eliminates two $O(N^2)$ scans during nav generation.

### 3. Faster Cold Boot & Mod Mounting
- **ZipFS Bulk Central-Directory + Persistent Local-Header Cache (`RVA 0x001458e0`, `ETS2ZipHdrCache.bin`):** Eliminates 300,000+ tiny unbuffered `ReadFile` syscalls when mounting huge ZIP-format mods (like `promods-eu-map-v285.scs`) by bulk-reading the entire Central Directory in 1 shot and serving all 30-byte local headers from a persistent cache (8-thread parallel scan on first launch, zero disk reads on repeat launches).
- **Fast Unit Registry Lookup (`RVA 0x0012dae0`):** Adds an 8-slot thread-local MRU table-slot fast path in front of ETS2's 204-table linear scan during `/def/*.sii` unit loading.
- **$O(1)$ Unit Attribute Lookup + Raw-Text `/def/` `.sii` / `@include .sui` Cache + Fast C++20 SII Lexer (`RVA 0x000ff2f0`, `0x0010aa90`, `0x0013e230`, `0x0013b0e0`, `ETS2DefTextCache.bin`):** Replaces 3.7M+ linear `strcmp` class-attribute walks with a per-class FNV-1a hash table + lock-free 64-slot TLS cache, caches raw decompressed `/def/` `.sii` + `@include .sui` text in one contiguous modset-keyed disk pack (`~23 ms` bulk read), and replaces 98.0% of Flex DFA lexer calls (`15.06M` tokens) with an inline C++20 scanner (`~3.44 s → ~1.86 s`, **`−1.58 s`**).
- **8-Thread Prefab Descriptor Collection (`RVA 0x007066a0`, `0x00706900`), $O(N)$ City-Country Linking (`RVA 0x006fe200`) & 8-Thread `RoadGraphBuild` (`RVA 0x004d26d0`):** Parallelizes `.ppd` UFS stat collection for 14,777 prefabs (`432 ms → 154 ms`), replaces city-linking loops with $O(N + C)$ hash maps (`0.04 ms`), and parallelizes road-graph position + 1.55M-edge construction across 8 threads (`556 ms → 215 ms`).
- **$O(N)$ Garage Update (`RVA 0x00acf590`):** Eliminates two $O(N \times M)$ linear scans over 975k items + 1.37M nodes and skips redundant full re-sorts of already-sorted UID arrays (`586 ms → 147 ms`).
- **Parallel Map Sector Prefetch, Fast `mem_file_t` Read, TLS Pool Batching, Parallel Sort & $O(1)$ Merge (`RVA 0x004567a0`, `0x0044efa0`, `0x000f8420`, `0x0010f230`, `0x0045ee20`, `0x00495cc0`, `0x004910a0`):** Prefetches all `.base` / `.aux` / `.data` / `.snd` sector files across 8 threads into RAM `mem_file_t` (`~107 ms`), replaces ~150M+ indirect virtual calls in `file_t::read` with direct inline `memcpy` (cutting sector parsing from `2,195 ms → 768 ms`), batches 5.23M SRW-locked stub/node allocations in thread-local caches, parallel-sorts ~1M items & ~1.36M nodes across 8 threads, and replaces `FUN_14045ee20`'s binary-search UID resolution with flat $O(1)$ UID hash tables + a single batched freelist commit (`3,481 ms → 1,264 ms` total).
- **All-Core Route Data Generation (`RVA 0x0079fd00`, `0x004956a0`, `0x007a0174`):** Redirects route-data Dijkstra tasks to the all-core worker pool and lifts the in-flight task cap from `10 → 31`.
- **Persistent `CompanyCargoAssignment` Cache (`RVA 0x006f95d0`, `ETS2CargoAssignCache.bin`):** Keyed by `game version + all dlc_*.scs + ordered active mods` (`modset_digest`). Replays 82,000+ company cargo assignments in ~7-8 ms instead of ~4.9 s; automatically invalidates on any mod/DLC/version change.
- **Cold-Boot Static-Map Hash Cache (`ETS2StaticMapHashCache.bin`):** Skips the ~500 ms cold-boot road-graph SHA-256 when `modset_digest` is unchanged.

### 4. Instant Convoy Mod Preparation & Zero-Hang Convoy Browser (`0/x` → `x/x` in Milliseconds)
- **Skip First-Time Online Play Notice (`RVA 0x00a129d0` / `DAT_14273ddef` at `RVA 0x0273ddef`):** Clears the one-shot `convoy.init.access` gate at startup so clicking Convoy opens `convoy.sessions` directly without the once-per-launch disclaimer popup.
- **Persistent Disk Cache + Non-Blocking Async Hardware SHA-256 (`RVA 0x008b2340`, `0x008b2be0`, `ETS2ModHashCache.bin`):**
  - Caches both `.scs`/`.zip` archives (`path, size, mtime`) and unpacked Workshop folder mods (`recursive file count + total bytes + name/mtime fingerprint`).
  - Cold/updated archives hash asynchronously on a background worker pool (up to 8 threads via Windows CNG `BCrypt` SHA-256, XOR-folding `digest[0..3]` bit-identically to ETS2 `FUN_1408b2be0`) so the UI never freezes even when Steam Workshop mods auto-update.
- **Direct Convoy Join Fix & Background Mod-Hash Pre-Warm (`RVA 0x005357b0`, `RVA 0x00533430`):** Automatically pre-warms any uncached active mods in the background after game load (`0 ms` UI stall) and populates the primary `ModHasher` (`mp_mgr + 0x738`) whenever `MPManager::create_mods_context` runs, so browsing Convoy lobbies never freezes even on a cold cache and joining a friend's Convoy via Steam invite or the Convoy browser works immediately without having to host a session first.
- **Fast Convoy Session Start & Freight Market Regen (`RVA 0x007bcc20`, `0x004ab6d0`, `0x00533760`):** Eliminates the `O(offers × companies × in_cargos)` target-company scan during Convoy session creation and Freight Market regeneration (`3,286 ms → 1,412 ms`, **2.33× faster**, 100% bit-exact) using an L1-resident per-`company_def` cargo bitset, an L2 flat `company → def_id` hash table, binary-searched `min_dist`, and single-shot bulk `PrismArray` copy.

### 5. Convoy Save-Loading Stability & False Economy-Reset Protection
- **Convoy Load-Save Timeout Hardening (`RVA 0x016ba5a0`, `0x016ba749`, `0x016ce977`, `0x016a96f0`):** Raises the client self-timeout (`15 s → 120 s`) and host remote-client kick timeout (`40 s → 120 s`), adds a 5 s post-load keepalive grace window on `client + 0x2238`, and logs detailed disconnect diagnostics (`ConvoyDisconnectDiag`).
- **Surgical Economy-Reset Guard (`RVA 0x00881700`):**
  - Stops random false-positive *"Game change detected"* resets caused by a single bad untaken Freight Market offer (`FUN_14087d890`: illegal trailer / missing target) by pruning only untaken background offers while preserving your active delivery and truck position.
  - Suppresses false-positive dynamic-prefab `company mismatch` resets (`FUN_14087cda0`, `ret=0x0087cf33`) and already-pruned orphaned depot resets (`FUN_14087ecb0`, `ret=0x0087f85e`) when active mods/DLCs/version are unchanged, while still allowing genuine resets (`g_force_economy_reset 1`, map/DLC changes, missing referenced objects, or missing HQ).

</details>

---

## Safety & Uninstalling

- Every hook and byte patch verifies the exact expected x64 signature before patching; if a future ETS2 update changes bytes, that hook is skipped cleanly instead of crashing.
- On game exit (`scs_telemetry_shutdown`), all original bytes are restored, worker threads joined, and trampolines freed.
- To uninstall, delete `bin\win_x64\plugins\ETS2-Optimizer.dll` (and the `ETS2*.bin` / `ETS2-Optimizer.log` files next to it).

## Building

Requires [Zig](https://ziglang.org/) (`zig c++`):

```powershell
.\build.ps1
```

---

## Disclaimer & Note to SCS Software

- This is an **unofficial, independent, open-source community project** and is not affiliated with, endorsed by, or supported by **SCS Software**. *Euro Truck Simulator 2* is a trademark of SCS Software s.r.o.
- The plugin loads through the official **SCS Telemetry SDK v1.01** interface, makes **no permanent changes to any game files on disk**, does **not** touch DRM, DLC checks, or gameplay fairness, and remains 100% compatible with vanilla Convoy sessions.
- **To the SCS Software engineering team:** Every bottleneck and bug addressed here is visible directly in the open-source code. You are more than welcome to use any of these findings to fix them natively in Prism3D / ETS2.
