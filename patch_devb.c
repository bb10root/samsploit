/*
 * Copyright (c) 2026 Oleksandr <oleksandr@e.email>
 *
 * This source code is licensed under the terms found in the LICENSE file
 * in the root directory of this source tree.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

/* For "open()" and file operations */
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>

/* QNX specific headers */
#include <sys/syspage.h>
#include <hw/sysinfo.h>

/* Custom libraries */
#include <libram.h>
#include <libelf.h>
#include <libarm.h>
#include "signatures.h"
#include <signature.h>
#include "anycmd.h"

#define ALIGN 16
#define CHUNK_SIZE (1024 * 1024 * 16) // Мапимо блоки по 16 МБ для прискорення пошуку

int main(int argc, char *argv[])
{
    char machine_name[256];
    int is8974 = 0;

    if (confstr(_CS_MACHINE, machine_name, sizeof(machine_name)) > 0)
    {
        if (strstr(machine_name, "MSM8974") != NULL)
        {
            printf("Platform detected: MSM8974\n");
            is8974 = 1;
        }
        else if (strstr(machine_name, "MSM8960") != NULL)
        {
            printf("Platform detected: MSM8960\n");
            is8974 = 0;
        }
        else
        {
            fprintf(stderr, "Error: Other platform detected.\n");
            return EXIT_FAILURE;
        }
    }
    else
    {
        perror("confstr failed");
        return EXIT_FAILURE;
    }

    const char *devb = "/proc/boot/devb-sdmmc-rim-msmsdcc";
    int fd = open(devb, O_RDONLY);
    if (fd < 0)
    {
        perror("Error: devb open failed");
        return EXIT_FAILURE;
    }

    struct stat st;
    if (fstat(fd, &st) != 0)
    {
        perror("Error: fstat failed");
        close(fd);
        return EXIT_FAILURE;
    }

    // Відображаємо ELF файл
    void *elf_map = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (elf_map == MAP_FAILED)
    {
        perror("Error: mmap ELF failed");
        close(fd);
        return EXIT_FAILURE;
    }

    elf_ctx_t ctx;
    if (elf_init_ctx(&ctx, elf_map) != 0)
    {
        fprintf(stderr, "Error: Not a valid ELF file\n");
        goto unmap_elf;
    }
    code_section_t text = elf_get_text(&ctx);

    size_t patch_addr = ((text.size + (ALIGN - 1)) & ~(ALIGN - 1));
    if (text.size % ALIGN == 0)
    {
        patch_addr += ALIGN; // додаємо padding
    }

    // залишок у сторінці після вирівнювання
    size_t remainder = PAGE_SIZE - (patch_addr % PAGE_SIZE);

    if (remainder < sizeof(anycmd))
    {
        fprintf(stderr, "Error: Not enough space for patch...\n");
        goto unmap_elf;
    }

    uint32_t memcpy_addr = elf_get_plt_entry(&ctx, "memcpy");
    uint32_t xpt_free_addr = elf_get_plt_entry(&ctx, "xpt_free");
    find_signatures(text.data, text.size);

    // Оновлення даних імпортованих функцій
    db[0].found = 1;
    db[0].found_offset = memcpy_addr;
    db[1].found = 1;
    db[1].found_offset = xpt_free_addr;

    int all_found = 1;
    for (int i = 0; i < SIG_COUNT; i++)
    {
        if (!db[i].found)
        {
            all_found = 0;
#ifdef DEBUG
            printf("debug: function '%s' not found \n", db[i].name);
#endif
        }
    }
    if (!all_found)
        goto unmap_elf;

    uint32_t devctl_addr = find_dword_offset(text.data, text.size, 0xC0201A11);
    if (devctl_addr == (uint32_t)-1)
    {
        devctl_addr = find_dword_offset(text.data, text.size, 0xC02C1A11);
#ifdef DEBUG
        printf("debug: original devctl not found, trying secondary\n");
#endif
    }
    if (devctl_addr == (uint32_t)-1)
    {
#ifdef DEBUG
        printf("debug: devctl not found\n");
#endif
        goto unmap_elf;
    }
    uint32_t ldr_addr = find_specific_ldr_offset(text.data, text.size, 0, devctl_addr);
    uint32_t bw_addr = 4 + calculate_beq_target(text.data, ldr_addr + 4, 0);

#ifdef DEBUG
    printf("debug: patch offset: 0x%x\n", (unsigned int)patch_addr);
    for (int i = 0; i < SIG_COUNT; i++)
    {
        printf("debug: %s offset: 0x%x\n", db[i].name, db[i].found_offset);
    }
    printf("debug: devctl offset: 0x%x\n", devctl_addr);
    printf("debug: ldr offset: 0x%x\n", ldr_addr);
    printf("debug: bw offset: 0x%x\n", bw_addr);
#endif

    uint32_t elf_crc = calculate_crc32(elf_map, PAGE_SIZE);
#ifdef DEBUG
    printf("debug: Target CRC32: 0x%x\n", elf_crc);
#endif

    uint32_t addr = 0;
    uint32_t size = 0;

    if (!is8974)
    {
        if (get_asinfo_region("1to1", &addr, &size) != 0)
        {
#ifdef DEBUG
            printf("debug: Region '1to1' not found.\n");
#endif
            goto unmap_elf;
        }
    }
    else
    {
        int found_count = 0;
        region_t *regions = get_asinfo_regions("ram", &found_count);

        if (regions && found_count >= 2)
        {
            addr = regions[0].addr;
            size = regions[0].size;
            free(regions);
        }
        else
        {
#ifdef DEBUG
            printf("debug: Region 'ram' allocation insufficient.\n");
#endif
            if (regions)
                free(regions);
            goto unmap_elf;
        }
    }

#ifdef DEBUG
    printf("debug: Found region - Address: 0x%08x, Size: %u bytes\n", addr, size);
#endif

    // ОПТИМІЗОВАНИЙ ПОШУК: Мапування великими шматками (Chunks) з плавним індикатором
    size_t target_ram = (size_t)-1;
    size_t total_pages_checked = 0;
    size_t total_pages = size / PAGE_SIZE;

    for (size_t chunk_off = 0; chunk_off < size; chunk_off += CHUNK_SIZE)
    {
        size_t current_chunk_size = CHUNK_SIZE;
        if (chunk_off + current_chunk_size > size)
        {
            current_chunk_size = size - chunk_off;
        }

        // Мапуємо великий шматок пам'яті за один раз
        void *chunk_map = mmap(NULL, current_chunk_size, PROT_READ, MAP_PHYS | MAP_SHARED, NOFD, addr + chunk_off);
        if (chunk_map == MAP_FAILED)
        {
            // Якщо шматок недоступний, враховуємо його сторінки в прогрес, щоб лічильник не збивався
            total_pages_checked += current_chunk_size / PAGE_SIZE;
            continue;
        }

        // Перебираємо сторінки всередині замапленого шматка
        for (size_t page_off = 0; page_off + PAGE_SIZE <= current_chunk_size; page_off += PAGE_SIZE)
        {
            uint8_t *page_ptr = (uint8_t *)chunk_map + page_off;

            if (calculate_crc32(page_ptr, PAGE_SIZE) == elf_crc)
            {
                target_ram = chunk_off + page_off;
                break;
            }

            total_pages_checked++;

            // Оновлюємо прогрес кожні 256 сторінок (1 МБ), щоб не гальмувати виводом у консоль
            if ((total_pages_checked % 256) == 0)
            {
                int percent = (int)((total_pages_checked * 100) / total_pages);
                // \33[2K очищає рядок, \r повертає каретку на початок
                printf("\33[2KChecking RAM: %d%% (0x%08x)\r", percent, addr + (uint32_t)(chunk_off + page_off));
                fflush(stdout);
            }
        }

        munmap(chunk_map, current_chunk_size);

        if (target_ram != (size_t)-1)
        {
            break; // Ціль знайдено
        }
    }

    // Повністю очищаємо рядок прогресу перед рухом далі
    printf("\33[2K\r");
    fflush(stdout);

    if (target_ram == (size_t)-1)
    {
        fprintf(stderr, "Error: Target ELF page not found in RAM.\n");
        goto unmap_elf;
    }

#ifdef DEBUG
    printf("debug: Target RAM region found at: 0x%zx\n", addr + target_ram);
#endif

    // 1. Фіксуємо зміщення всередині anycmd (тут все правильно)
    size_t idx_cmd = 0;
    while (idx_cmd + 4 < sizeof(anycmd))
    {
        if ((anycmd[idx_cmd] == 0) && ((anycmd[idx_cmd + 3] & 0xE8) == 0xE8))
        {
            uint32_t bx_id = decode_thumb2_branch(idx_cmd, &anycmd[idx_cmd]);
            uint8_t thumb = bx_id & 1;
            uint8_t idx = (bx_id & 0xFF) >> 2;
            generate_thumb2_branch(patch_addr + idx_cmd, (db[idx].found_offset | thumb), &anycmd[idx_cmd]);
        }
        idx_cmd += get_thumb_instruction_length(anycmd[idx_cmd + 1] << 8 | anycmd[idx_cmd]);
    }

    // 2. МАРУЄМО ШМАТОК ПАМ'ЯТІ ТАК, ЩОБ ФУНКЦІЇ LIBARM ПРАЦЮВАЛИ ПРАВИЛЬНО.
    // Нам потрібно замапити пам'ять від addr + target_ram (база ELF),
    // але імітувати для функцій libarm, що ми працюємо з повним файлом.

    size_t max_offset = patch_addr + sizeof(anycmd);
    if (devctl_addr + 4 > max_offset)
        max_offset = devctl_addr + 4;
    if (bw_addr + 4 > max_offset)
        max_offset = bw_addr + 4;
    size_t map_size = (max_offset + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);

    void *ram_map = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_PHYS | MAP_SHARED, NOFD, addr + target_ram);
    if (ram_map == MAP_FAILED)
    {
        perror("Error: mmap target ram failed");
        goto unmap_elf;
    }

    // ТЕПЕР УВАГА: ram_map ПОЧИНАЄТЬСЯ З БАЗИ ELF (addr + target_ram).
    // Тому додавати target_ram сюди більше НЕ ТРЕБА!

    // Записуємо патч на його зміщення від початку ELF
    memcpy((uint8_t *)ram_map + patch_addr, &anycmd[0], sizeof(anycmd));

    // Патчимо devctl використовуючи чисте зміщення від початку мапінгу
    if (((uint8_t *)ram_map)[devctl_addr + 2] == 0x20)
    {
        ((uint8_t *)ram_map)[devctl_addr + 2] = 0x2C;
#ifdef DEBUG
        printf("debug: devctl patched successfully\n");
#endif
    }

    // ВИПРАВЛЕННЯ ДЛЯ LIBARM:
    // Передаємо реальний покажчик на інструкцію в пам'яті нашого процесу,
    // але логічні зміщення (bw_addr та patch_addr) передаємо як є від початку файлу!
    patch_bw_instruction((uint8_t *)ram_map + bw_addr, bw_addr, patch_addr);

    // Скидаємо кеш
    msync(ram_map, map_size, MS_SYNC);
    munmap(ram_map, map_size);

unmap_elf:
    munmap(elf_map, st.st_size);
    close(fd);
    return 0;
}