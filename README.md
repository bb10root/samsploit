# devb-sdmmc-rim-msmsdcc Binary Patcher & Raw SD/MMC `devctl`

This repo has tools to patch the QNX `devb-sdmmc-rim-msmsdcc` storage driver and to read and test eMMC memory. The target platforms are Qualcomm MSM8960 and MSM8974 (BlackBerry 10 / QNX Neutrino, ARMv7 / Thumb-2).

This document also describes the injected `sdmmc_raw_cmd_devctl` handler and the `sdmmc_raw_cmd_t` userspace protocol.


## Safety & Backups

Always create a **full, verified backup** of your target data, partitions, or firmware before running this tool.

- **Back up first:** Save copies of critical partitions, configuration/NV data, and user files to separate storage before making any modifications.
- **Verify integrity:** Confirm that your backups are readable and verify their checksums (e.g., `sha256sum`) prior to proceeding.
- **Ensure stable power:** Avoid running write or patch operations on low battery or unstable USB connections.
- **Test safely:** Whenever possible, dry-run commands or test on disposable/non-production hardware first.

## Disclaimer

This software is provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and noninfringement. **Use entirely at your own risk.** Because this tool interacts with low-level system components, firmware, partitions, or hardware interfaces, incorrect usage or unexpected states may cause permanent data loss, void your warranty, or render your device inoperable ("bricked"). The author(s) and contributors shall not be held liable for any direct, indirect, incidental, or consequential damages resulting from the use or inability to use this software.

This project is the result of independent reverse engineering conducted strictly for **educational, interoperability, preservation, and security research purposes** on devices and software that you **own** or have **explicit authorization** to analyze or modify. It is **not affiliated with, endorsed by, sponsored by, or officially connected to** any hardware manufacturer or software vendor. All product names, logos, and trademarks belong to their respective owners.

This repository does **not** contain proprietary firmware dumps, extracted ROMs, private signing keys, or copyrighted binaries from third-party vendors. Users are solely responsible for obtaining any required files lawfully from their own devices and complying with local laws regarding reverse engineering and interoperability.

## License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see the [LICENSE](LICENSE) file for full details.


## Contents

1. [Overview](#1-overview)
2. [What is in the repo](#2-what-is-in-the-repo)
3. [Patcher architecture & modes](#3-patcher-architecture--modes)
4. [Injected handler: `sdmmc_raw_cmd_devctl`](#4-injected-handler-sdmmc_raw_cmd_devctl)
5. [`sdmmc_raw_cmd_t` request format](#5-sdmmc_raw_cmd_t-request-format)
6. [Supported internal driver functions](#6-supported-internal-driver-functions)
7. [Userspace usage example (QNX)](#7-userspace-usage-example-qnx)
8. [Security & error handling](#8-security--error-handling)
9. [MMC tool](#9-mmc-tool)
10. [Notes](#10-notes)

## 1. Overview

This project consists of two tightly coupled components targeting the QNX SD/MMC block driver (`/proc/boot/devb-sdmmc-rim-msmsdcc`):

- **Binary Patcher (`main.c`):** Injects a position-adjusted Thumb-2 payload (`anycmd`) into the padding gap after the driver's `.text` section, relocates internal branch targets, changes the `devctl` command code from `0xC0201A11` to `0xC02C1A11`, and hooks the driver's branch instruction (`b.w`) to redirect execution into the injected handler. Patching is supported either *on disk* or *live in physical RAM*.
- **Injected Payload (`sdmmc_raw_cmd_devctl`):** A custom CAM `CCB_DEVCTL` handler that exposes raw SD/MMC/eMMC command execution (including ADTC data transfers up to 16 MB) and direct access to selected internal driver functions from userspace.

## 2. What is in the repo

| File | Type | Purpose |
| --- | --- | --- |
| `sdmmc.c` | C | Patch payload. Adds a raw SD/MMC command handler (`sdmmc_raw_cmd_devctl`) to the driver. |
| `patch_devb.c` | C | Patcher for QNX targets. Finds code signatures in the driver and injects the payload. |
| `patch_devb_x.c` | C | Patcher that works on a file (`--file`) or in RAM on QNX (`--mem`). Uses ELF parsing, PLT lookup, and hash search. |
| `mmc_tool.c` | C | CLI tool with `dump`, `info`, and `diag` commands for eMMC devices. |
| `patch_asm.py` | Python | Rewrites assembly code. Replaces function calls with named stubs from a TOML file. |
| `bin2c.py` | Python | Turns a binary file into a C header array (`anycmd.h`). |
| `sig_gen.py` | Python | Builds `signatures.h` from `signatures.txt`. |
| `signatures.txt` | Text | Byte patterns of driver functions, with wildcards. |
| `uni.toml`, `8960v10.3.3.3216.toml` | TOML | Function address tables for one driver version. |
| `include/` | C headers | Helpers for ELF, ARM/Thumb, RAM, hashes, MMC, and device structures. |
| `patch_devb`, `patch_devb_arm`, `patch_devb_intel`, `mmc_tool` | Binary | Pre-built tool programs. |
| `build.sh`, `build_debug.sh` | Script | Build scripts for the BlackBerry NDK toolchain. |

## 3. Patcher architecture & modes

### Command-line usage

```bash
# On QNX (both modes available)
./patcher --mem
./patcher --file [path_to_file]

# On non-QNX hosts (file patching only)
./patcher --file [path_to_file]
```

If `[path_to_file]` is omitted in `--file` mode, the patcher defaults to `/proc/boot/devb-sdmmc-rim-msmsdcc`.

### Step-by-step workflow

1. **Target mapping & gap calculation:** The target ELF is mapped read-only via `mmap()`, its `.text` section is extracted, and a 16-byte-aligned offset (`patch_addr`) is computed immediately after `text.size`. The patcher verifies that the remaining space up to the next 4 KB page boundary (`PAGE_SIZE`) can fit `sizeof(anycmd)`.
2. **Symbol & signature resolution:** Resolves PLT entries for `memcpy` and `xpt_free`, runs `find_signatures()` across `.text` to populate `db[]`, locates the target `devctl` dword (`0xC0201A11`, or `0xC02C1A11` as fallback), finds the referencing `ldr` instruction, and computes the hook location (`bw_addr`).
3. **Payload relocation:** Walks Thumb-2 instructions in `anycmd`, decodes placeholder branch targets via `decode_thumb2_branch()`, and rewrites them using `generate_thumb2_branch()` so they jump to the real driver functions relative to `patch_addr`.
4. **Patch application:**
   - **`--mem` (QNX-only live RAM patch):** Identifies the SoC via `confstr(_CS_MACHINE)` (`MSM8960` uses the `"1to1"` region; `MSM8974` uses the first `"ram"` region). Computes an `xxHash32` digest of the first 256 bytes of the source ELF and scans physical memory in 16 MB chunks (`MAP_PHYS`). Once located, maps the region read/write, copies `anycmd`, flips the `devctl` byte from `0x20` to `0x2C`, patches the `b.w` hook, and synchronizes with `msync()`.
   - **`--file` (on-disk patch):** Opens the ELF with `O_RDWR`, writes `anycmd` into the padding gap, patches the `devctl` byte and `b.w` instruction, and calls `update_elf32_headers_raw()` to resize the ELF32 headers to include the new payload size for QNX runtime compatibility.

> **Note on ARMv7 cache coherency & permissions:** Live memory patching (`--mem`) requires root/physical-memory privileges on QNX. Because the code modifies executable instructions in physical RAM, ensuring D-Cache flush and I-Cache invalidation for the target driver mapping is important on ARMv7 platforms.

### Build

The build needs the BlackBerry NDK 10.3 toolchain (`ntoarmv7-*`) and a host `gcc`.

```bash
./build.sh
```

`build.sh` does these steps:

- Compiles `sdmmc.c` for ARM and runs `patch_asm.py`, `bin2c.py`, and `sig_gen.py`.
- Builds `patch_devb`, `patch_devb_arm`, `mmc_tool` for ARM.
- Builds `patch_devb_intel` for the host (file mode only).
- Removes temporary files.

`build_debug.sh` is the debug variant. It also tries to build `msm_emmc.c`, which is not in this repo.

## 4. Injected handler: `sdmmc_raw_cmd_devctl`

The injected handler replaces the hooked `devctl` branch inside `devb-sdmmc-rim-msmsdcc`. It uses stub function pointers (e.g., `_memcpy`, `sdio_alloc_cmd`, `sdio_send_cmd`, `sdio_alloc`, `sdio_free`, `_sdio_synchronize`, `sdio_set_partition`, `mmc_init_device`) whose addresses are resolved and patched during injection.

Requests are dispatched in two modes based on `req->cmd_idx`:

- **Internal driver call mode** (when `req->cmd_idx & SDMMC_INTERNAL_FUNC_MASK` is non-zero): Invokes internal driver routines directly via `GET_INTERNAL_CMD(req->cmd_idx)`.
- **Raw SD/MMC command mode** (default path): Validates `cmd_idx <= 255`, allocates an `sdio_cmd_t`, configures flags/arguments, optionally allocates a DMA buffer for ADTC data transfers (capped at 16 MB), dispatches the command synchronously with `sdio_send_cmd()` (default timeout 1000 ms), copies the 4-word response (`cmd->rsp`) back to `req->rsp`, and returns read data in the trailing buffer.

## 5. `sdmmc_raw_cmd_t` request format

The `devctl()` buffer passed from userspace must start with the `sdmmc_raw_cmd_t` header, immediately followed by an optional raw data payload when `data_dir != SDMMC_RAW_DATA_NONE`.

```c
#define SDMMC_RAW_DATA_NONE   0
#define SDMMC_RAW_DATA_READ   1
#define SDMMC_RAW_DATA_WRITE  2

typedef struct {
    uint32_t cmd_idx;         /* SD/MMC command index (0-255), OR
                                 internal call if (cmd_idx & SDMMC_INTERNAL_FUNC_MASK) */
    union {
        /* Standard raw SD/MMC command parameters */
        struct {
            uint32_t cmd_arg;      /* 32-bit SD/MMC command argument */
            uint32_t cmd_flags;    /* Driver SCF_* flags (response type, CRC, busy, etc.) */
            uint32_t data_dir;     /* SDMMC_RAW_DATA_NONE / READ / WRITE */
            uint32_t blocksize;    /* Block size in bytes (e.g., 512) */
            uint32_t blocks;       /* Number of blocks (blocksize * blocks <= 16 MB) */
            uint32_t timeout_ms;   /* Command timeout in ms (0 = default 1000 ms) */
        } mmc;

        /* Internal driver function parameters */
        struct {
            uint32_t param1;
            uint32_t param2;
        } func;
    } p;

    uint32_t rsp[4];          /* Output: 128-bit (4-word) card response on EOK */
} sdmmc_raw_cmd_t;
```

### Buffer layout

- **Header:** `sizeof(sdmmc_raw_cmd_t)` bytes.
- **Trailing payload:** `blocksize * blocks` bytes (required for READ/WRITE, maximum 16 MB). Total buffer size must be at least `sizeof(sdmmc_raw_cmd_t) + (blocksize * blocks)`.
- For `SDMMC_RAW_DATA_WRITE`, populate the trailing payload before calling `devctl()`.
- For `SDMMC_RAW_DATA_READ`, read the returned bytes from the trailing payload after `EOK`.

## 6. Supported internal driver functions

| Internal command ID | Underlying driver call | Parameters | Notes |
| --- | --- | --- | --- |
| `FUNC_SDIO_SYNCHRONIZE` | `_sdio_synchronize(dev, param1, param2)` | `param1`: `int io`<br>`param2`: `int ncmds` | Synchronizes pending SDIO/eMMC commands. |
| `FUNC_SDIO_SET_PARTITION` | `sdio_set_partition(dev, param1)` | `param1`: `uint32_t partition` | Switches active eMMC hardware partition (User, Boot1, Boot2, RPMB). |
| `FUNC_MMC_INIT_DEVICE` | `mmc_init_device(dev->hc, param1, param2)` | `param1`: `uint32_t ocr`<br>`param2`: `int flgs` | Re-initializes the MMC device; returns `ENODEV` if `dev->hc == NULL`. |
| *Any other ID* | — | — | Returns `ENOSYS` (Function not implemented). |

## 7. Userspace usage example (QNX)

Open the target block device (e.g., `/dev/hd0`) and issue `devctl()` using the patched command code `0xC02C1A11`.

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <devctl.h>
#include <errno.h>

#define DCMD_SDMMC_RAW_CMD 0xC02C1A11 /* Patched devctl command code */

/* Example 1: Send raw CMD8 (SEND_EXT_CSD) and read 512 bytes */
int send_ext_csd(int fd, uint8_t out_buf[512])
{
    size_t data_len = 512;
    size_t total_len = sizeof(sdmmc_raw_cmd_t) + data_len;
    uint8_t *buf = calloc(1, total_len);
    if (!buf) {
        return ENOMEM;
    }

    sdmmc_raw_cmd_t *req = (sdmmc_raw_cmd_t *)buf;
    req->cmd_idx = 8;                      /* CMD8 (SEND_EXT_CSD) */
    req->p.mmc.cmd_arg = 0;
    req->p.mmc.cmd_flags = /* SCF_CTYPE_ADTC | SCF_RSP_R1 | SCF_DIR_IN */ 0;
    req->p.mmc.data_dir = SDMMC_RAW_DATA_READ;
    req->p.mmc.blocksize = 512;
    req->p.mmc.blocks = 1;
    req->p.mmc.timeout_ms = 2000;

    int status = 0;
    int rc = devctl(fd, DCMD_SDMMC_RAW_CMD, buf, total_len, &status);
    if (rc == EOK && status == EOK) {
        memcpy(out_buf, buf + sizeof(sdmmc_raw_cmd_t), data_len);
    }

    free(buf);
    return (rc != EOK) ? rc : status;
}

/* Example 2: Switch eMMC partition via internal driver call */
int switch_emmc_partition(int fd, uint32_t partition)
{
    sdmmc_raw_cmd_t req;
    memset(&req, 0, sizeof(req));

    req.cmd_idx = SDMMC_INTERNAL_FUNC_MASK | FUNC_SDIO_SET_PARTITION;
    req.p.func.param1 = partition;

    int status = 0;
    int rc = devctl(fd, DCMD_SDMMC_RAW_CMD, &req, sizeof(req), &status);
    return (rc != EOK) ? rc : status;
}

int main(void)
{
    int fd = open("/dev/hd0", O_RDWR);
    if (fd < 0) {
        perror("open");
        return 1;
    }

    uint8_t ext_csd[512];
    int err = send_ext_csd(fd, ext_csd);
    if (err == EOK) {
        printf("EXT_CSD read OK (rev=%u)\n", ext_csd[192]);
    } else {
        fprintf(stderr, "send_ext_csd failed: %s\n", strerror(err));
    }

    close(fd);
    return (err == EOK) ? 0 : 1;
}
```

## 8. Security & error handling

- **Pointer & bounds checks:** `sdmmc_raw_cmd_devctl` guards against `NULL` pointers for `ccb`, `hba`, `cam_devctl_data`, `hba->ext`, `ext->device`, and `dev->hc`, and ensures `data_size <= ccb->cam_devctl_size - sizeof(sdmmc_raw_cmd_t)`.
- **Error normalization:** Errors from `sdio_send_cmd()` are preserved if `ret == ETIMEDOUT` and otherwise normalized to `EIO`.
- **Resource cleanup:** Both `data_buffer` (via `sdio_free`) and `cmd` (via `sdio_free_cmd`) are freed in the shared `cleanup:` path before setting `ccb->cam_devctl_status` and returning `CAM_REQ_CMP`.

## 9. MMC tool

`mmc_tool` uses the patched `devctl` command to show device info, dump memory, and run read-only diagnostics.

```bash
./mmc_tool [global options] <command> [command options]
```

Global options:

- `-d, --device FILE` – device node, default `/dev/emmc/boot0`
- `-v, --verbose` – verbose output
- `-h, --help` – show help

Commands:

- `dump` – read eMMC RAM to a file (`-o FILE`, default `/tmp/ram.bin`). Supports Samsung devices only (manufacturer ID `0x15`).
- `info` – show eMMC device info.
- `diag` – read-only checks of SRAM, `EXT_CSD`, boot write-protect state, and related data.

## 10. Notes

- The patcher needs the signatures and TOML table to match the target driver version. A new driver version needs new entries in `signatures.txt` and a new TOML file.
- Some comments and debug messages are in Ukrainian.
- `patch_devb.c` and `sdmmc.c` use hard-coded QNX-specific calls and structures.

---

Copyright © 2026 Oleksandr <oleksandr@e.email>. Licensed under the terms in the `LICENSE` file at the root of the source tree.
