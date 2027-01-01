/*
 * Copyright (c) 2026 Oleksandr <oleksandr@e.email>
 *
 * This source code is licensed under the terms found in the LICENSE file
 * in the root directory of this source tree.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#ifdef __QNX__
#include <sys/syspage.h>
#include <hw/sysinfo.h>
#include <libram.h>
#endif

#include <libelf.h>
#include <libarm.h>
#include "signatures.h"
#include <signature.h>
#include "anycmd.h"

#define ALIGN 16
#define PAGE_SIZE 4096
#define CHUNK_SIZE (1024 * 1024 * 16) // 16 MB chunks
#define ELF_MAGIC "\x7f\x45\x4c\x46"

// Зовнішні функції, що використовуються у find_elf_in_memory
uint32_t xxHash32_Universal(const void *input, size_t length, uint32_t seed);
void *find_elf_in_memory(const void *start_addr, const void *end_addr, uint32_t target_hash);

typedef enum {
    MODE_NONE,
    MODE_MEM,
    MODE_FILE
} patch_mode_t;

void print_usage(const char *prog_name)
{
#ifdef __QNX__
    fprintf(stderr, "Usage: %s <--mem | --file> [path_to_file]\n", prog_name);
#else
    fprintf(stderr, "Usage: %s --file [path_to_file] (Memory patch is QNX-only)\n", prog_name);
#endif
}

int main(int argc, char *argv[])
{
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    patch_mode_t mode = MODE_NONE;
    if (strcmp(argv[1], "--file") == 0) {
        mode = MODE_FILE;
    }
#ifdef __QNX__
    else if (strcmp(argv[1], "--mem") == 0) {
        mode = MODE_MEM;
    }
#endif
    else {
        fprintf(stderr, "Error: Unknown or unsupported option '%s'\n", argv[1]);
        print_usage(argv[0]);
        return 1;
    }

    const char *devb = "/proc/boot/devb-sdmmc-rim-msmsdcc";
    if (argc > 2 && mode == MODE_FILE) {
        devb = argv[2];
    }

#ifdef DEBUG
    printf("[DEBUG] Target binary path: %s\n", devb);
#endif

    int fd = open(devb, O_RDONLY);
    if (fd < 0) {
        perror("Error opening target file (O_RDONLY)");
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        perror("Error executing fstat");
        close(fd);
        return 1;
    }

#ifdef DEBUG
    printf("[DEBUG] Target file size: %lld bytes\n", (long long)st.st_size);
#endif

    void *elf_map = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd); 
    if (elf_map == MAP_FAILED) {
        perror("Error executing mmap on ELF binary");
        return 1;
    }

    elf_ctx_t ctx;
    if (elf_init_ctx(&ctx, elf_map) != 0) {
        fprintf(stderr, "Error: Target binary is not a valid ELF file\n");
        goto unmap_elf;
    }
    code_section_t text = elf_get_text(&ctx);

#ifdef DEBUG
    printf("[DEBUG] ELF code section data: %p, size: 0x%zx\n", text.data, text.size);
#endif

    size_t patch_addr = ((text.size + (ALIGN - 1)) & ~(ALIGN - 1));
    if (text.size % ALIGN == 0) {
        patch_addr += ALIGN; 
    }

    size_t remainder = PAGE_SIZE - (patch_addr % PAGE_SIZE);

#ifdef DEBUG
    printf("[DEBUG] Calculated patch offset: 0x%zx\n", patch_addr);
    printf("[DEBUG] Page remainder space: %zu bytes (Required: %zu)\n", remainder, sizeof(anycmd));
#endif

    if (remainder < sizeof(anycmd)) {
        fprintf(stderr, "Error: Not enough space for patch...\n");
        goto unmap_elf;
    }

    uint32_t memcpy_addr = elf_get_plt_entry(&ctx, "memcpy");
    uint32_t xpt_free_addr = elf_get_plt_entry(&ctx, "xpt_free");

#ifdef DEBUG
    printf("[DEBUG] PLT entry 'memcpy': 0x%x\n", memcpy_addr);
    printf("[DEBUG] PLT entry 'xpt_free': 0x%x\n", xpt_free_addr);
#endif

    find_signatures(text.data, text.size);

    db[0].found = 1;
    db[0].found_offset = memcpy_addr;
    db[1].found = 1;
    db[1].found_offset = xpt_free_addr;

    for (int i = 0; i < SIG_COUNT; i++) {
        if (!db[i].found) {
            fprintf(stderr, "Error: Required function signature '%s' not found\n", db[i].name);
            goto unmap_elf;
        }
#ifdef DEBUG
        else {
            printf("[DEBUG] Function '%s' verified at offset: 0x%x\n", db[i].name, db[i].found_offset);
        }
#endif
    }

    uint32_t devctl_addr = find_dword_offset(text.data, text.size, 0xC0201A11);
    if (devctl_addr == (uint32_t)-1) {
#ifdef DEBUG
        printf("[DEBUG] Primary devctl dword not found, trying secondary...\n");
#endif
        devctl_addr = find_dword_offset(text.data, text.size, 0xC02C1A11);
    }
    if (devctl_addr == (uint32_t)-1) {
        fprintf(stderr, "Error: devctl dword signature not found\n");
        goto unmap_elf;
    }

    uint32_t ldr_addr = find_specific_ldr_offset(text.data, text.size, 0, devctl_addr);
    uint32_t bw_addr = 4 + calculate_beq_target(text.data, ldr_addr + 4, 0);

#ifdef DEBUG
    printf("[DEBUG] Target devctl offset: 0x%x\n", devctl_addr);
    printf("[DEBUG] Target ldr offset: 0x%x\n", ldr_addr);
    printf("[DEBUG] Target bw offset: 0x%x\n", bw_addr);
#endif

    int idx_cmd = 0;
#ifdef DEBUG
    printf("[DEBUG] Adjusting branches inside anycmd payload...\n");
#endif
    while (idx_cmd + 4 < sizeof(anycmd)) {
        if ((anycmd[idx_cmd] == 0) && ((anycmd[idx_cmd + 3] & 0xE8) == 0xE8)) {
            uint32_t bx_id = decode_thumb2_branch(idx_cmd, &anycmd[idx_cmd]);
            uint8_t thumb = bx_id & 1;
            uint8_t idx = (bx_id & 0xFF) >> 2;

            if (idx >= SIG_COUNT) {
                fprintf(stderr, "[ERROR] Critical branch decode failure at PC offset 0x%x!\n", idx_cmd);
                goto unmap_elf;
            }

            if (db[idx].found_offset == 0) {
                fprintf(stderr, "[ERROR] Branch points to unresolved function '%s'!\n", db[idx].name);
                goto unmap_elf;
            }

#ifdef DEBUG
            printf("[DEBUG] Branch fixup at anycmd + 0x%x -> %s (0x%x)\n", idx_cmd, db[idx].name, db[idx].found_offset);
#endif
            generate_thumb2_branch(patch_addr + idx_cmd, (db[idx].found_offset | thumb), &anycmd[idx_cmd]);
        }
        idx_cmd += get_thumb_instruction_length(anycmd[idx_cmd + 1] << 8 | anycmd[idx_cmd]);
    }

#ifdef __QNX__
    if (mode == MODE_MEM) {
        char machine_name[256];
        int is8974 = 0;

        if (confstr(_CS_MACHINE, machine_name, sizeof(machine_name)) > 0) {
            if (strstr(machine_name, "MSM8974") != NULL) {
                printf("Platform detected: MSM8974\n");
                is8974 = 1;
            } else if (strstr(machine_name, "MSM8960") != NULL) {
                printf("Platform detected: MSM8960\n");
                is8974 = 0;
            } else {
                fprintf(stderr, "Error: Other platform detected: %s\n", machine_name);
                goto unmap_elf;
            }
        } else {
            perror("confstr failed");
            goto unmap_elf;
        }

        uint32_t addr = 0;
        uint32_t size = 0;

        if (!is8974) {
            if (get_asinfo_region("1to1", &addr, &size) != 0) {
                fprintf(stderr, "Error: Region '1to1' not found.\n");
                goto unmap_elf;
            }
        } else {
            int found_count = 0;
            region_t *regions = get_asinfo_regions("ram", &found_count);

            if (regions && found_count >= 2) {
                addr = regions[0].addr;
                size = regions[0].size;
                free(regions);
            } else {
                fprintf(stderr, "Error: Region 'ram' allocation insufficient.\n");
                if (regions) free(regions);
                goto unmap_elf;
            }
        }

#ifdef DEBUG
        printf("[DEBUG] Scanning target region: Address 0x%08x, Size: %u bytes\n", addr, size);
#endif

        uint32_t target_hash = xxHash32_Universal(elf_map, 256, 0);
#ifdef DEBUG
        printf("[DEBUG] Source ELF target hash (xxHash32): 0x%08x\n", target_hash);
#endif
        size_t target_ram = (size_t)-1;

        // Пошук безпечними шматками (Chunks)
        for (size_t chunk_off = 0; chunk_off < size; chunk_off += CHUNK_SIZE) {
            size_t current_chunk_size = CHUNK_SIZE;
            if (chunk_off + current_chunk_size > size) {
                current_chunk_size = size - chunk_off;
            }

            void *chunk_map = mmap(NULL, current_chunk_size, PROT_READ, MAP_PHYS | MAP_SHARED, NOFD, addr + chunk_off);
            if (chunk_map == MAP_FAILED) {
#ifdef DEBUG
                printf("[DEBUG] Skip chunk offset 0x%zx (mmap failed)\n", chunk_off);
#endif
                continue; 
            }

            const uint8_t *start_p = (const uint8_t *)chunk_map;
            const uint8_t *end_p = start_p + current_chunk_size;
            
            void *found_ptr = find_elf_in_memory(start_p, end_p, target_hash);

            if (found_ptr != NULL) {
                target_ram = chunk_off + (size_t)((uint8_t *)found_ptr - start_p);
#ifdef DEBUG
                printf("[DEBUG] Match found inside chunk offset 0x%zx at virtual ptr %p\n", chunk_off, found_ptr);
#endif
                munmap(chunk_map, current_chunk_size);
                break; 
            }

            munmap(chunk_map, current_chunk_size);
        }

        if (target_ram == (size_t)-1) {
            fprintf(stderr, "Error: Target ELF page not found in RAM.\n");
            goto unmap_elf;
        }

#ifdef DEBUG
        printf("[DEBUG] Target RAM physical location identified at: 0x%zx\n", addr + target_ram);
#endif

        size_t max_offset = patch_addr + sizeof(anycmd);
        if (devctl_addr + 4 > max_offset) max_offset = devctl_addr + 4;
        if (bw_addr + 4 > max_offset) max_offset = bw_addr + 4;
        size_t map_size = (max_offset + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);

#ifdef DEBUG
        printf("[DEBUG] Mapping write-target memory chunk. Size: 0x%zx\n", map_size);
#endif
        void *ram_map = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_PHYS | MAP_SHARED, NOFD, addr + target_ram);
        if (ram_map == MAP_FAILED) {
            perror("Error: mmap target ram failed");
            goto unmap_elf;
        }

#ifdef DEBUG
        printf("[DEBUG] Memory writing payload to target offset: 0x%zx\n", patch_addr);
#endif
        memcpy((uint8_t *)ram_map + patch_addr, &anycmd[0], sizeof(anycmd));

        if (((uint8_t *)ram_map)[devctl_addr + 2] == 0x20) {
            ((uint8_t *)ram_map)[devctl_addr + 2] = 0x2C;
#ifdef DEBUG
            printf("[DEBUG] devctl byte modified successfully at memory offset: 0x%x\n", devctl_addr + 2);
#endif
        } else {
#ifdef DEBUG
            printf("[DEBUG] Warning: devctl target byte at memory offset 0x%x mismatch (Expected 0x20, found 0x%x)\n",
                   devctl_addr + 2, ((uint8_t *)ram_map)[devctl_addr + 2]);
#endif
        }

#ifdef DEBUG
        printf("[DEBUG] Executing patch_bw_instruction at memory offset: 0x%x\n", bw_addr);
#endif
        patch_bw_instruction((uint8_t *)ram_map + bw_addr, bw_addr, patch_addr);

        msync(ram_map, map_size, MS_SYNC);
        munmap(ram_map, map_size);
        printf("Memory successfully patched inside RAM target region.\n");
    }
    else
#endif
    if (mode == MODE_FILE) {
#ifdef DEBUG
        printf("[DEBUG] Entering file modification mode.\n");
#endif
        int out_fd = open(devb, O_RDWR);
        if (out_fd < 0) {
            perror("Error opening target file for writing (O_RDWR)");
            goto unmap_elf;
        }

#ifdef DEBUG
        printf("[DEBUG] Writing anycmd payload into padding gap at file offset: 0x%zx\n", patch_addr);
#endif
        lseek(out_fd, patch_addr, SEEK_SET);
        if (write(out_fd, &anycmd[0], sizeof(anycmd)) != sizeof(anycmd)) {
            perror("Error writing payload patch");
        }

        if (text.data[devctl_addr + 2] == 0x20) {
            uint8_t patch_byte = 0x2C;
#ifdef DEBUG
            printf("[DEBUG] Modifying devctl file byte at offset: 0x%x to 0x2C\n", devctl_addr + 2);
#endif
            lseek(out_fd, devctl_addr + 2, SEEK_SET);
            if (write(out_fd, &patch_byte, 1) != 1) {
                perror("Error writing devctl patch byte");
            }
        } else {
#ifdef DEBUG
            printf("[DEBUG] Warning: devctl target file byte at offset 0x%x mismatch (Found: 0x%x)\n",
                   devctl_addr + 2, text.data[devctl_addr + 2]);
#endif
        }

        uint8_t bw_buffer[4];
        memcpy(bw_buffer, text.data + bw_addr, 4);
#ifdef DEBUG
        printf("[DEBUG] Patching file b.w instruction at offset: 0x%x. Original bytes: %02x %02x %02x %02x\n",
               bw_addr, bw_buffer[0], bw_buffer[1], bw_buffer[2], bw_buffer[3]);
#endif
        patch_bw_instruction(bw_buffer, bw_addr, patch_addr);

        lseek(out_fd, bw_addr, SEEK_SET);
        if (write(out_fd, bw_buffer, 4) != 4) {
            perror("Error writing instruction branch patch");
        }

        printf("File successfully patched directly in the padding gap. ELF headers kept original.\n");
        close(out_fd);
        size_t new_code_size = patch_addr + sizeof(anycmd);
        
#ifdef DEBUG
        printf("[DEBUG] Resizing ELF headers to virtual code size: 0x%zx\n", new_code_size);
#endif
        if (update_elf32_headers_raw(devb, new_code_size) == 0) {
            printf("ELF headers successfully resized to 0x%zx for QNX runtime compatibility.\n", new_code_size);
        } else {
            fprintf(stderr, "Warning: Payload written, but ELF headers modification failed!\n");
        }        
    }

unmap_elf:
#ifdef DEBUG
    printf("[DEBUG] Cleaning up, unmapping source ELF context.\n");
#endif
    munmap(elf_map, st.st_size);
    return 0;
}