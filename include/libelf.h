#ifndef _LIBELF_H_INCLUDED
#define _LIBELF_H_INCLUDED

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// Додано для сумісності з POSIX функціями open, read, write, lseek, close
#include <fcntl.h>
#include <unistd.h>

#ifdef __QNX__
#include <sys/elf.h>
#else
#include <elf.h>
#endif

#define PAGE_SIZE 4096
#define ALIGN_UP(addr, size) (((uintptr_t)(addr) + ((size) - 1)) & ~((uintptr_t)(size) - 1))

#define ELF_MAGIC "\x7f\x45\x4c\x46" // "\x7fELF"

// Забезпечуємо наявність макросу розпакування індексу символу з релокації
#ifndef ELF32_R_SYM
#define ELF32_R_SYM(val) ((val) >> 8)
#endif

// ГАРАНТУЄМО НАЯВНІСТЬ БАЗОВИХ КОНСТАНТ ELF ДЛЯ СУМІСНОСТІ QNX/LINUX
#ifndef PT_LOAD
#define PT_LOAD    1
#endif
#ifndef PT_DYNAMIC
#define PT_DYNAMIC 2
#endif
#ifndef PF_X
#define PF_X       1  // Прапорець виконання (Execute)
#endif
#ifndef PF_W
#define PF_W       2  // Прапорець запису (Write)
#endif
#ifndef PF_R
#define PF_R       4  // Прапорець читання (Read)
#endif

// ГАРАНТУЄМО НАЯВНІСТЬ ДИНАМІЧНИХ МАКРОСІВ ТА СТРУКТУР (для сумісності з QNX)
#ifndef DT_NULL
#define DT_NULL     0
#define DT_PLTGOT   3
#define DT_STRTAB   5
#define DT_SYMTAB   6
#define DT_RELSZ    18
#define DT_REL      17
#define DT_PLTRELSZ 2
#define DT_JMPREL   23

typedef int32_t  Elf32_Sword;
typedef uint32_t Elf32_Word;
typedef uint32_t Elf32_Addr;

typedef struct
{
    Elf32_Sword d_tag;
    union
    {
        Elf32_Word d_val;
        Elf32_Addr d_ptr;
    } d_un;
} Elf32_Dyn;
#endif

typedef struct
{
    void *map;
    Elf32_Ehdr *ehdr;
    Elf32_Phdr *phdr;
    Elf32_Sym *dynsym;
    char *dynstr;
    Elf32_Rel *rel_plt;
    uint32_t plt_vaddr;
    int rel_plt_count;
} elf_ctx_t;

typedef struct
{
    uint8_t *data;
    uint32_t size;
    uint32_t vaddr;
} code_section_t;

static uint32_t _elf_vaddr_to_off(elf_ctx_t *ctx, uint32_t vaddr)
{
    if (!vaddr)
        return 0;
    for (int i = 0; i < ctx->ehdr->e_phnum; i++)
    {
        Elf32_Phdr *p = &ctx->phdr[i];
        if (p->p_type == PT_LOAD && vaddr >= p->p_vaddr && vaddr < p->p_vaddr + p->p_memsz)
        {
            return (vaddr - p->p_vaddr) + p->p_offset;
        }
    }
    return 0;
}

static inline int elf_init_ctx(elf_ctx_t *ctx, void *map)
{
    memset(ctx, 0, sizeof(elf_ctx_t));
    ctx->map = map;
    ctx->ehdr = (Elf32_Ehdr *)map;
    ctx->phdr = (Elf32_Phdr *)(map + ctx->ehdr->e_phoff);

    Elf32_Dyn *dyn = NULL;
    uint32_t jmprel_vaddr = 0;

    // 1. Пошук Dynamic Segment
    for (int i = 0; i < ctx->ehdr->e_phnum; i++)
    {
        if (ctx->phdr[i].p_type == PT_DYNAMIC)
        {
            dyn = (Elf32_Dyn *)(map + ctx->phdr[i].p_offset);
            break;
        }
    }
    if (!dyn)
        return -1;

    // 2. Збір даних з Dynamic секції
    for (; dyn->d_tag != DT_NULL; dyn++)
    {
        switch (dyn->d_tag)
        {
        case DT_STRTAB:
            ctx->dynstr = (char *)(map + _elf_vaddr_to_off(ctx, dyn->d_un.d_ptr));
            break;
        case DT_SYMTAB:
            ctx->dynsym = (Elf32_Sym *)(map + _elf_vaddr_to_off(ctx, dyn->d_un.d_ptr));
            break;
        case DT_JMPREL:
            jmprel_vaddr = dyn->d_un.d_ptr;
            break;
        case DT_PLTRELSZ:
            ctx->rel_plt_count = dyn->d_un.d_val / sizeof(Elf32_Rel);
            break;
        }
    }

    if (jmprel_vaddr)
    {
        ctx->rel_plt = (Elf32_Rel *)(map + _elf_vaddr_to_off(ctx, jmprel_vaddr));
    }

    // 3. ПОШУК PLT БЕЗ СЕКЦІЙ (для ARM QNX)
    if (ctx->rel_plt_count > 0 && ctx->rel_plt)
    {
        for (int i = 0; i < ctx->ehdr->e_phnum; i++)
        {
            if (ctx->phdr[i].p_type == PT_LOAD && (ctx->phdr[i].p_flags & PF_X))
            {
                ctx->plt_vaddr = jmprel_vaddr - 4;
            }
        }
    }

    if (ctx->plt_vaddr < 0x100)
    {
        uint32_t *p = (uint32_t *)map;
        for (int i = 0; i < 0x2000; i++)
        {
            if (p[i] == 0xe52de004)
            {
                ctx->plt_vaddr = i * 4;
                break;
            }
        }
    }

    return 0;
}

static inline code_section_t elf_get_text(elf_ctx_t *ctx)
{
    code_section_t section = {NULL, 0, 0};
    for (int i = 0; i < ctx->ehdr->e_phnum; i++)
    {
        if (ctx->phdr[i].p_type == PT_LOAD && (ctx->phdr[i].p_flags & PF_X))
        {
            section.data = (uint8_t *)(ctx->map + ctx->phdr[i].p_offset);
            section.size = ctx->phdr[i].p_filesz;
            section.vaddr = ctx->phdr[i].p_vaddr;
            break;
        }
    }
    return section;
}

static inline uint32_t elf_get_plt_entry(elf_ctx_t *ctx, const char *func_name)
{
    if (!ctx->dynsym || !ctx->rel_plt || !ctx->dynstr)
        return 0;

    int sym_idx = -1;
    for (int i = 0; i < 5000; i++)
    {
        if (ctx->dynsym[i].st_name && strcmp(ctx->dynstr + ctx->dynsym[i].st_name, func_name) == 0)
        {
            sym_idx = i;
            break;
        }
    }
    if (sym_idx == -1)
        return 0;

    int rel_idx = -1;
    for (int i = 0; i < ctx->rel_plt_count; i++)
    {
        if (ELF32_R_SYM(ctx->rel_plt[i].r_info) == (uint32_t)sym_idx)
        {
            rel_idx = i;
            break;
        }
    }
    if (rel_idx == -1)
        return 0;

    static uint32_t *plt_entries = NULL;
    static int found_count = 0;

    if (plt_entries == NULL)
    {
        plt_entries = malloc(ctx->rel_plt_count * sizeof(uint32_t));
        if (!plt_entries) return 0;

        code_section_t text = elf_get_text(ctx);
        uint32_t *ptr = (uint32_t *)text.data;

        for (uint32_t i = 0; i < text.size / 4 - 2; i++)
        {
            if ((ptr[i] & 0xFFFFF000) == 0xE28FC000)
            {
                if (found_count < ctx->rel_plt_count)
                {
                    plt_entries[found_count++] = text.vaddr + (i * 4);
                }
            }
        }
    }

    if (rel_idx < found_count)
    {
        return plt_entries[rel_idx];
    }

    return 0;
}

// Повинна бути оголошена як екстерн або статік (залежно від реалізації xxHash в іншому файлі)
extern uint32_t xxHash32_Universal(const void *input, size_t len, uint32_t seed);

// Додано модифікатор static inline
static inline void *find_elf_in_memory(const void *start_addr, const void *end_addr, uint32_t target_hash)
{
    const uint8_t *current = (const uint8_t *)ALIGN_UP(start_addr, PAGE_SIZE);
    const uint8_t *end = (const uint8_t *)end_addr;

    while (current + PAGE_SIZE <= end)
    {
        if (memcmp(current, ELF_MAGIC, 4) == 0)
        {
            if (xxHash32_Universal(current, 256, 0) == target_hash)
            {
                return (void *)current;
            }
        }
        current += PAGE_SIZE;
    }

    return NULL;
}

// Додано модифікатор static inline для запобігання помилкам лінкування
static inline int update_elf32_headers_raw(const char *file_path, size_t new_code_size)
{
    int fd = open(file_path, O_RDWR);
    if (fd < 0) {
        perror("Error opening file for raw ELF patching");
        return -1;
    }

    Elf32_Ehdr ehdr;
    if (read(fd, &ehdr, sizeof(Elf32_Ehdr)) != sizeof(Elf32_Ehdr)) {
        perror("Error reading ELF Header");
        close(fd);
        return -1;
    }

    // Перевірка магічного числа ELF
    if (ehdr.e_ident[0] != 0x7F || ehdr.e_ident[1] != 'E' ||
        ehdr.e_ident[2] != 'L' || ehdr.e_ident[3] != 'F') {
        fprintf(stderr, "Error: Not a valid ELF file for header patching\n");
        close(fd);
        return -1;
    }

    // 1. Модифікація Program Header (PT_LOAD з правом виконання RX)
    for (int i = 0; i < ehdr.e_phnum; i++) {
        Elf32_Phdr phdr;
        off_t phdr_off = ehdr.e_phoff + (i * ehdr.e_phentsize);

        lseek(fd, phdr_off, SEEK_SET);
        if (read(fd, &phdr, sizeof(Elf32_Phdr)) == sizeof(Elf32_Phdr)) {
            // Шукаємо завантажувальний сегмент коду (PT_LOAD та Executable flag)
            if (phdr.p_type == PT_LOAD && (phdr.p_flags & PF_X)) {
                if (new_code_size > phdr.p_filesz) {
#ifdef DEBUG
                    printf("[DEBUG] Raw Phdr PT_LOAD updated: 0x%x -> 0x%zx\n", phdr.p_filesz, new_code_size);
#endif
                    phdr.p_filesz = new_code_size;
                    if (phdr.p_memsz < new_code_size) {
                        phdr.p_memsz = new_code_size;
                    }
                    lseek(fd, phdr_off, SEEK_SET);
                    if (write(fd, &phdr, sizeof(Elf32_Phdr)) != sizeof(Elf32_Phdr)) {
                        perror("Error writing updated Phdr");
                    }
                }
                break;
            }
        }
    }

    // 2. Модифікація Section Header (.text)
    // Спочатку зчитуємо секцію string table (.shstrtab), щоб порівнювати імена за зміщенням sh_name
    Elf32_Shdr strtab_shdr;
    off_t strtab_off = ehdr.e_shoff + (ehdr.e_shstrndx * ehdr.e_shentsize);
    lseek(fd, strtab_off, SEEK_SET);

    if (read(fd, &strtab_shdr, sizeof(Elf32_Shdr)) == sizeof(Elf32_Shdr)) {
        char *shstrtab = malloc(strtab_shdr.sh_size);
        if (shstrtab) {
            lseek(fd, strtab_shdr.sh_offset, SEEK_SET);
            if (read(fd, shstrtab, strtab_shdr.sh_size) == (ssize_t)strtab_shdr.sh_size) {
                for (int i = 0; i < ehdr.e_shnum; i++) {
                    Elf32_Shdr shdr;
                    off_t shdr_off = ehdr.e_shoff + (i * ehdr.e_shentsize);

                    lseek(fd, shdr_off, SEEK_SET);
                    if (read(fd, &shdr, sizeof(Elf32_Shdr)) == sizeof(Elf32_Shdr)) {
                        const char *sec_name = &shstrtab[shdr.sh_name];
                        if (strcmp(sec_name, ".text") == 0) {
                            if (new_code_size > shdr.sh_size) {
#ifdef DEBUG
                                printf("[DEBUG] Raw Shdr .text updated: 0x%x -> 0x%zx\n", shdr.sh_size, new_code_size);
#endif
                                shdr.sh_size = new_code_size;
                                lseek(fd, shdr_off, SEEK_SET);
                                if (write(fd, &shdr, sizeof(Elf32_Shdr)) != sizeof(Elf32_Shdr)) {
                                    perror("Error writing updated Shdr");
                                }
                            }
                            break;
                        }
                    }
                }
            }
            free(shstrtab);
        }
    }

    close(fd);
    return 0;
}

#endif /* _LIBELF_H_INCLUDED */