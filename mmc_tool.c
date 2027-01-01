/*
 * Copyright (c) 2026 Oleksandr <oleksandr@e.email>
 *
 * This source code is licensed under the terms found in the LICENSE file
 * in the root directory of this source tree.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <unistd.h>

#include <libmmc.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdbool.h>
/* For "open()" */
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>


#define DEFAULT_RAMOUT "/tmp/ram.bin"
#define DEFAULT_DEVICE "/dev/emmc/boot0"
#define APP_NAME "mmc-tool"
#define APP_VERSION "1.1.0"
#include <banner.h>

/* Зсув для getopt на деяких системах (наприклад, QNX/BSD) */
#ifdef __QNX__
extern int optreset;
#endif

#define MAX_OPTIONS_PER_CMD 64
#define MAX_EXCLUSIVE_GROUPS 16

/* ============================================================
   CORE TYPES
   ============================================================ */

typedef int (*option_handler)(void *cfg, const char *arg);

struct cli_option
{
    const char *long_name;
    char short_name; /* 0 if none */
    int has_arg;     /* no_argument, required_argument */
    const char *arg_name;
    const char *description;
    const char *default_value; /* auto-applied */
    int required;
    int exclusive_group; /* 0 = none */
    option_handler handler;
};

struct cli_command
{
    const char *name;
    const char *description;
    int (*validate)(void *cfg);
    void (*execute)(void *cfg);
    void *config;
    struct cli_option *options;
};

/* ============================================================
   GLOBAL CONFIG
   ============================================================ */

struct global_cfg
{
    int verbose;
    const char *device;
};

struct global_cfg global = {0};

static int global_set_verbose(void *c, const char *arg)
{
    (void)arg;
    ((struct global_cfg *)c)->verbose = 1;
    return 0;
}

static int global_set_device(void *c, const char *arg)
{
    ((struct global_cfg *)c)->device = arg;
    return 0;
}

static struct cli_option global_options[] = {
    {"verbose", 'v', no_argument, NULL,
     "Enable global verbose", NULL, 0, 0,
     global_set_verbose},

    {"device", 'd', required_argument, "FILE",
     "emmc device partition", DEFAULT_DEVICE, 0, 0,
     global_set_device},

    {"help", 'h', no_argument, NULL,
     "Show help", NULL, 0, 0,
     NULL},

    {NULL, 0, 0, NULL, NULL, NULL, 0, 0, NULL}
};

/* ============================================================
   HELP
   ============================================================ */

static void print_command_help(const char *prog, struct cli_command *cmd)
{
    printf("Usage: %s %s [OPTIONS]\n\n", prog, cmd->name);
    printf("%s\n\n", cmd->description);

    printf("Global options:\n\n");
    for (int i = 0; global_options[i].long_name; i++)
    {
        struct cli_option *o = &global_options[i];
        printf("  ");
        if (o->short_name)
            printf("-%c, ", o->short_name);
        else
            printf("    ");
        printf("--%s", o->long_name);
        if (o->has_arg == required_argument)
            printf(" <%s>", o->arg_name);
        printf("\n      %s\n\n", o->description);
    }

    printf("Command options:\n\n");
    for (int i = 0; cmd->options[i].long_name; i++)
    {
        struct cli_option *o = &cmd->options[i];
        printf("  ");
        if (o->short_name)
            printf("-%c, ", o->short_name);
        else
            printf("    ");
        printf("--%s", o->long_name);
        if (o->has_arg == required_argument)
            printf(" <%s>", o->arg_name);
        printf("\n      %s", o->description);
        if (o->default_value)
            printf(" (default: %s)", o->default_value);
        printf("\n\n");
    }
}

static void print_global_help(const char *prog, struct cli_command *cmds)
{
    printf("Usage: %s [GLOBAL OPTIONS] <command> [options]\n\n", prog);

    printf("Commands:\n\n");
    for (int i = 0; cmds[i].name; i++)
        printf("  %-10s %s\n", cmds[i].name, cmds[i].description);

    printf("\nUse '%s <command> --help' for details.\n", prog);
}

/* ============================================================
   AUTO DEFAULT APPLICATION
   ============================================================ */

static int apply_option_defaults(struct cli_option *opts, void *cfg)
{
    for (int i = 0; opts[i].long_name; i++)
    {
        if (opts[i].default_value && opts[i].handler)
        {
            if (opts[i].handler(cfg, opts[i].default_value) != 0)
                return -1;
        }
    }
    return 0;
}

/* ============================================================
   PARSER
   ============================================================ */

static int parse_options(int argc, char **argv, struct cli_option *opts, void *cfg)
{
    int count = 0;
    while (opts[count].long_name) count++;

    if (count > MAX_OPTIONS_PER_CMD) {
        fprintf(stderr, "Internal Error: Too many options defined.\n");
        return -1;
    }

    /* Алокація на стеку замість динамічного heap-виділення */
    struct option long_opts[MAX_OPTIONS_PER_CMD + 1];
    bool option_seen[MAX_OPTIONS_PER_CMD] = {false};
    char short_opts[128];
    int short_pos = 0;

    for (int i = 0; i < count; i++)
    {
        long_opts[i].name = opts[i].long_name;
        long_opts[i].has_arg = opts[i].has_arg;
        long_opts[i].flag = NULL;
        long_opts[i].val = 1000 + i; /* Унікальний маркер для лонг-опцій */

        if (opts[i].short_name && short_pos < (int)sizeof(short_opts) - 2)
        {
            short_opts[short_pos++] = opts[i].short_name;
            if (opts[i].has_arg == required_argument) {
                short_opts[short_pos++] = ':';
            }
        }
    }
    long_opts[count] = (struct option){NULL, 0, NULL, 0};
    short_opts[short_pos] = '\0';

    int opt;
    int long_index = 0;
    bool used_exclusive[MAX_EXCLUSIVE_GROUPS] = {false};

    optind = 1;
#ifdef __QNX__
    optreset = 1;
#endif

    while ((opt = getopt_long(argc, argv, short_opts, long_opts, &long_index)) != -1)
    {
        int idx = -1;

        /* Визначаємо точний індекс опції */
        if (opt >= 1000)
        {
            idx = opt - 1000;
        }
        else
        {
            for (int i = 0; i < count; i++)
            {
                if (opts[i].short_name && opts[i].short_name == opt)
                {
                    idx = i;
                    break;
                }
            }
        }

        if (idx == -1 || idx >= count) {
            return -1;
        }

        struct cli_option *o = &opts[idx];

        /* Обробка запиту довідки */
        if (o->handler == NULL && strcmp(o->long_name, "help") == 0) {
            return 1;
        }

        /* Обробка ексклюзивних груп */
        if (o->exclusive_group)
        {
            int g = o->exclusive_group;
            if (g < 0 || g >= MAX_EXCLUSIVE_GROUPS)
            {
                fprintf(stderr, "Internal Error: exclusive group out of bounds (%d)\n", g);
                return -1;
            }
            if (used_exclusive[g])
            {
                fprintf(stderr, "Exclusive options conflict (group %d)\n", g);
                return -1;
            }
            used_exclusive[g] = true;
        }

        /* Виклик колбеку ініціалізації параметра */
        if (o->handler)
        {
            if (o->handler(cfg, optarg) != 0) {
                return -1;
            }
        }

        option_seen[idx] = true;
    }

    /* Валідація обов'язкових параметрів */
    for (int i = 0; i < count; i++)
    {
        if (opts[i].required && !option_seen[i])
        {
            fprintf(stderr, "Missing required option --%s\n", opts[i].long_name);
            return -1;
        }
    }

    return 0;
}

/* ============================================================
   COMMAND: dump
   ============================================================ */

struct dump_cfg
{
    const char *outfile;
    int verbose;
};

static int dump_set_out(void *c, const char *arg)
{
    ((struct dump_cfg *)c)->outfile = arg;
    return 0;
}

static int dump_set_verbose(void *c, const char *arg)
{
    (void)arg;
    ((struct dump_cfg *)c)->verbose = 1;
    return 0;
}

static int dump_validate(void *c)
{
    (void)c;
    return 0;
}

static void dump_execute(void *c)
{
    struct dump_cfg *cfg = c;
    printf("Dumping RAM to %s\n", cfg->outfile);

    int fd = -1;
    int error;
    SDMMC_DEVICE_INFO info;

    if ((fd = open(global.device, O_RDONLY)) == -1)
    {
        fprintf(stderr, "Error with open() on %s. Make sure it exists.\n", global.device);
        perror(NULL);
        exit(EXIT_FAILURE);
    }
    printf("Opened %s\n", global.device);

    if ((error = devctl(fd, DCMD_SDMMC_DEVICE_INFO, &info, sizeof(info), NULL)) != 0)
    {
        fprintf(stderr, "Error Reading DEVICE_INFO: %s\n", strerror(error));
        goto cleanup;
    }

    if (cfg->verbose || global.verbose)
    {
        printf(" Type: %s\n", info.dtype == 1 ? "MMC" : info.dtype == 2 ? "SD" : "UNKNOWN");
        printf(" Manufacturer ID: %s(0x%02X) \n", vendorFromID(info.mid), info.mid);
        printf(" Product name : %s\n", info.pnm);
        printf(" Product serial number : %08x\n", info.psn);
        printf(" OEM ID: %d\n", info.oid);
        printf(" Date: %d.%d\n", info.year, info.month);
        printf(" RCA = %d\n", info.rca);
    }

    if (0x15 == info.mid)
    {
        /* Samsung */
        // mmc_read_ram_to_file(fd, 0, 0xC0000, cfg->outfile);
        mmc_read_ram_to_filex(fd, 0x00000, 0xC0000, cfg->outfile);

        printf("Read done!\n");
    }
    else
    {
        printf("Unsupported manufacturer\n");
    }

cleanup:
    if (fd != -1) {
        close(fd);
    }
}

static struct cli_option dump_options[] = {
    {"output", 'o', required_argument, "FILE",
     "Output file", DEFAULT_RAMOUT, 0, 0,
     dump_set_out},

    {"verbose", 0, no_argument, NULL,
     "Enable command verbose", NULL, 0, 0,
     dump_set_verbose},

    {"help", 'h', no_argument, NULL,
     "Show help", NULL, 0, 0,
     NULL},

    {NULL, 0, 0, NULL, NULL, NULL, 0, 0, NULL}
};

/* ============================================================
   COMMAND: info
   ============================================================ */

struct info_cfg
{
    int verbose;
};

static int info_set_verbose(void *c, const char *arg)
{
    (void)arg;
    ((struct info_cfg *)c)->verbose = 1;
    return 0;
}

static int info_validate(void *c)
{
    (void)c;
    return 0;
}

static void info_execute(void *c)
{
    struct info_cfg *cfg = c;
    printf("Showing EMMC info...\n");
    int fd = -1;
    int error;
    uint32_t rsp[4];

    struct
    {
        SDMMC_CARD_REGISTER cr;
        uint8_t reg[512];
    } req;

    SDMMC_DEVICE_INFO info;

    if ((fd = open(global.device, O_RDONLY)) == -1)
    {
        fprintf(stderr, "Error with open() on %s. Make sure it exists.\n", global.device);
        perror(NULL);
        exit(EXIT_FAILURE);
    }
    printf("Opened %s\n", global.device);

    if ((error = devctl(fd, DCMD_SDMMC_DEVICE_INFO, &info, sizeof(info), NULL)) != 0)
    {
        fprintf(stderr, "Error Reading DEVICE_INFO: %s\n", strerror(error));
        goto cleanup;
    }

    printf(" Type: %s\n", info.dtype == 1 ? "MMC" : info.dtype == 2 ? "SD" : "UNKNOWN");
    printf(" Manufacturer ID: %s(0x%02X) \n", vendorFromID(info.mid), info.mid);
    printf(" Product name : %s\n", info.pnm);
    printf(" Product serial number : %08x\n", info.psn);
    printf(" OEM ID: %d\n", info.oid);
    printf(" Date: %d.%d\n", info.year, info.month);
    printf(" RCA = %d\n", info.rca);

    uint32_t rca = info.rca;

    SDMMC_PARTITION_INFO partinfo;
    memset(&partinfo, 0, sizeof(partinfo));
    partinfo.action = SDMMC_PI_ACTION_GET;
    partinfo.ptype = SDMMC_PTYPE_BOOT1;
    if ((error = devctl(fd, DCMD_SDMMC_PART_INFO, &partinfo, sizeof(partinfo), NULL)) != 0)
    {
        fprintf(stderr, "SDMMC_PART_INFO: %s\n", strerror(error));
        goto cleanup;
    }
    printf("\n");
    printf(" Flags: 0x%X\n", partinfo.pflags);
    printf(" Start: 0x%llx\n", partinfo.start_lba);
    printf(" Count: 0x%llx\n", partinfo.num_lba);
    printf(" Read count: 0x%llx\n", partinfo.rc);
    printf(" Write count: 0x%llx\n", partinfo.wc);
    printf(" Trim count: 0x%llx\n", partinfo.tc);
    printf(" Erase count: 0x%llx\n", partinfo.ec);
    printf(" Discard count: 0x%llx\n", partinfo.dc);

    if (cfg->verbose || global.verbose)
    {
        memset(&req, 0, sizeof(req));
        req.cr.action = SDMMC_CR_ACTION_READ;
        req.cr.type = SDMMC_REG_TYPE_CID;
        if ((error = devctl(fd, DCMD_SDMMC_CARD_REGISTER, &req, sizeof(req.cr) + 16, NULL)) != 0)
        {
            fprintf(stderr, "SDMMC_CARD_REGISTER (CID): %s\n", strerror(error));
            goto cleanup;
        }
        printf("CID Read done: ");
        mem_display(&req.reg);
        printf("\n");

        memset(&req, 0, sizeof(req));
        req.cr.action = SDMMC_CR_ACTION_READ;
        req.cr.type = SDMMC_REG_TYPE_CSD;
        if ((error = devctl(fd, DCMD_SDMMC_CARD_REGISTER, &req, sizeof(req.cr) + 16, NULL)) != 0)
        {
            fprintf(stderr, "SDMMC_CARD_REGISTER (CSD): %s\n", strerror(error));
            goto cleanup;
        }

        printf("CSD Read done: ");
        mem_display(&req.reg);
        printf("\n");
        mmc_parse_mmc_csd((uint32_t *)&req.reg);

        memset(&req, 0, sizeof(req));
        req.cr.action = SDMMC_CR_ACTION_READ;
        req.cr.type = SDMMC_REG_TYPE_EXT_CSD;
        if ((error = devctl(fd, DCMD_SDMMC_CARD_REGISTER, &req, sizeof(req), NULL)) != 0)
        {
            fprintf(stderr, "SDMMC_CARD_REGISTER (EXT_CSD): %s\n", strerror(error));
            goto cleanup;
        }

        send_raw_cmd_no_data(fd, 13, rca << 16, SCF_RSP_R1, 1000, rsp);
        printf("SEND_STATUS: %x\n", rsp[0]);
        printf("Card Status: 0x%08X\n", rsp[0]);
        printf("  Ready: %s\n", (rsp[0] & (1 << 8)) ? "YES" : "NO");
        printf("  State: %u\n", (rsp[0] >> 9) & 0xF);

        uint8_t ext_csd[512];
        printf("Read EXT_CSD\n");

        int ret = send_raw_cmd_read(fd, 8, 0, SCF_RSP_R1, 512, 1, ext_csd, sizeof(ext_csd), 3000, rsp);
        if (ret == 0)
        {
            printf("Success! Response: 0x%08X\n", rsp[0]);
            for (int i = 0; i < 512; i++)
            {
                printf("%02X ", ext_csd[i]);
                if ((i + 1) % 16 == 0)
                    printf("\n");
            }
        }
        else
        {
            printf("Read block failed\n");
        }
    }

cleanup:
    if (fd != -1) {
        close(fd);
    }
}

static struct cli_option info_options[] = {
    {"verbose", 0, no_argument, NULL,
     "Enable command verbose", NULL, 0, 0,
     info_set_verbose},

    {"help", 'h', no_argument, NULL,
     "Show help", NULL, 0, 0,
     NULL},

    {NULL, 0, 0, NULL, NULL, NULL, 0, 0, NULL}
};

/* ============================================================
   COMMAND: diag
   ============================================================ */

struct diag_cfg
{
    int verbose;
};

static int diag_set_verbose(void *c, const char *arg)
{
    (void)arg;
    ((struct diag_cfg *)c)->verbose = 1;
    return 0;
}

static int diag_validate(void *c)
{
    (void)c;
    return 0;
}

#define DIAG_PCID_PTR_ADDR       0x80160u
#define DIAG_BOOT_WP_GATE_ADDR   0x8016Cu
#define DIAG_WP_MODE_ADDR        0x82048u
#define DIAG_EXT_CSD_ADDR        0x82088u
#define DIAG_PCID_SNAPSHOT       0x82068u
#define DIAG_HOST_BLOCK_SIZE     512u
#define DIAG_CMD62_FLAGS         (SCF_WAIT_DRDY | SCF_DIR_IN | SCF_RSP_R1B | SCF_CTYPE_AC)
#define DIAG_R1_FAIL_MASK         (CDS_ERROR_MSK | R1_WP_ERASE_SKIP)

static uint32_t diag_decode_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int diag_cmd_checked(int fd, uint32_t cmd, uint32_t arg, uint32_t flags)
{
    uint32_t rsp[4] = {0};
    int ret;

    ret = send_raw_cmd_no_data(fd, cmd, arg, flags, 1000, rsp);
    if (ret != 0) {
        fprintf(stderr, "[DIAG] CMD%" PRIu32 " arg=0x%08" PRIX32
                " failed: ret=%d\n", cmd, arg, ret);
        return -1;
    }
    if ((rsp[0] & DIAG_R1_FAIL_MASK) != 0) {
        fprintf(stderr, "[DIAG] CMD%" PRIu32 " arg=0x%08" PRIX32
                " R1 error: 0x%08" PRIX32 "\n", cmd, arg, rsp[0]);
        errno = EIO;
        return -1;
    }

    return 0;
}

static int diag_exit_cmd62(int fd)
{
    int ret = 0;

    if (diag_cmd_checked(fd, 62, 0xefac62ec, DIAG_CMD62_FLAGS) < 0)
        ret = -1;
    if (diag_cmd_checked(fd, 62, 0x00deccee, DIAG_CMD62_FLAGS) < 0)
        ret = -1;

    return ret;
}

/* Caller must hold vendor read-RAM mode (0x10210002); CMD36 is the byte count. */
static int diag_read_dword_in_mode(int fd, uint32_t addr, uint32_t *out)
{
    uint8_t block[DIAG_HOST_BLOCK_SIZE] = {0};
    uint32_t rsp[4] = {0};
    int ret;

    if (out == NULL || (addr & 3u) != 0) {
        errno = EINVAL;
        return -1;
    }

    /* Copy exactly four bytes from addr to the staging buffer. */
    if (diag_cmd_checked(fd, 35, addr, SCF_RSP_R1) < 0)
        return -1;
    if (diag_cmd_checked(fd, 36, 4, SCF_RSP_R1) < 0)
        return -1;
    if (diag_cmd_checked(fd, 38, 0, SCF_RSP_R1B) < 0)
        return -1;

    /* Only block[0..3] are fresh; the remaining transport bytes are ignored. */
    ret = send_raw_cmd_read(fd, 17, 0,
                            SCF_RSP_R1 | SCF_CTYPE_ADTC | SCF_DIR_IN,
                            DIAG_HOST_BLOCK_SIZE, 1,
                            block, sizeof(block), 3000, rsp);
    if (ret != 0) {
        fprintf(stderr, "[DIAG] CMD17 read failed at 0x%08" PRIX32
                ": ret=%d\n", addr, ret);
        return -1;
    }
    if ((rsp[0] & DIAG_R1_FAIL_MASK) != 0) {
        fprintf(stderr, "[DIAG] CMD17 R1 error at 0x%08" PRIX32
                ": 0x%08" PRIX32 "\n", addr, rsp[0]);
        errno = EIO;
        return -1;
    }

    *out = diag_decode_le32(block);
    return 0;
}

static int diag_compare_dword(const char *label, uint32_t addr,
                              uint32_t actual, const uint8_t *expected)
{
    uint32_t expected_word;

    if (label == NULL || expected == NULL) {
        errno = EINVAL;
        return -1;
    }

    expected_word = diag_decode_le32(expected);
    printf("[COMPARE] %-20s addr=0x%08" PRIX32
           " RAM=0x%08" PRIX32 " CMD8=0x%08" PRIX32 " %s\n",
           label, addr, actual, expected_word,
           actual == expected_word ? "OK" : "MISMATCH");

    if (actual != expected_word) {
        errno = EIO;
        return -1;
    }

    return 0;
}

/* No WP/EXT_CSD modification or flash-write opcode is used. */
static void diag_execute(void *c)
{
    int fd = -1;
    int error;
    int failed = 0;
    int mode_active = 0;
    int verbose = ((struct diag_cfg *)c)->verbose || global.verbose;
    SDMMC_DEVICE_INFO info;
    uint8_t ext_csd[DIAG_HOST_BLOCK_SIZE] = {0};
    uint32_t rsp[4] = {0};
    uint32_t rca;
    uint32_t state;
    uint32_t pcid_ptr = 0;
    uint32_t boot_wp_gate = 0;
    uint32_t wp_mode0 = 0;
    uint32_t wp_mode1 = 0;
    uint32_t ram_word = 0;

    memset(&info, 0, sizeof(info));
    printf("[DIAG] Read-only EMMC SRAM/EXT_CSD diagnostics\n");

    fd = open(global.device, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "[DIAG] open(%s): %s\n",
                global.device, strerror(errno));
        failed = 1;
        goto cleanup;
    }

    error = devctl(fd, DCMD_SDMMC_DEVICE_INFO, &info, sizeof(info), NULL);
    if (error != 0) {
        fprintf(stderr, "[DIAG] DEVICE_INFO: %s\n", strerror(error));
        failed = 1;
        goto cleanup;
    }

    if (verbose) {
        printf(" Type: %s\n",
               info.dtype == DEV_TYPE_MMC ? "MMC" :
               info.dtype == DEV_TYPE_SD ? "SD" : "UNKNOWN");
        printf(" Manufacturer ID: %s(0x%02X)\n",
               vendorFromID(info.mid), info.mid);
        printf(" Product name: %.8s\n", info.pnm);
        printf(" Product serial number: %08x\n", info.psn);
        printf(" OEM ID: %d\n", info.oid);
        printf(" Date: %d.%d\n", info.year, info.month);
    }
    rca = info.rca;
    printf("[DIAG] RCA=0x%04" PRIX32 "\n", rca);

    error = send_raw_cmd_no_data(fd, 13, rca << 16,
                                 SCF_CTYPE_AC | SCF_RSP_R1, 1000, rsp);
    if (error != 0 || (rsp[0] & DIAG_R1_FAIL_MASK) != 0) {
        fprintf(stderr, "[DIAG] CMD13 failed: ret=%d R1=0x%08" PRIX32 "\n",
                error, rsp[0]);
        failed = 1;
        goto cleanup;
    }

    state = (rsp[0] >> 9) & 0xFu;
    printf("[DIAG] Card status=0x%08" PRIX32 " state=%" PRIu32 "\n",
           rsp[0], state);
    if (state != 4u) {
        fprintf(stderr, "[DIAG] Card is not in TRAN state; aborting\n");
        failed = 1;
        goto cleanup;
    }

    error = send_raw_cmd_read(fd, 8, 0,
                              SCF_RSP_R1 | SCF_CTYPE_ADTC | SCF_DIR_IN,
                              DIAG_HOST_BLOCK_SIZE, 1,
                              ext_csd, sizeof(ext_csd), 3000, rsp);
    if (error != 0 || (rsp[0] & DIAG_R1_FAIL_MASK) != 0) {
        fprintf(stderr, "[DIAG] CMD8 EXT_CSD read failed: ret=%d R1=0x%08" PRIX32 "\n",
                error, rsp[0]);
        failed = 1;
        goto cleanup;
    }

    printf("[CMD8] EXT_CSD[173] BOOT_WP=0x%02X "
           "EXT_CSD[174] BOOT_WP_STATUS=0x%02X\n",
           (unsigned int)ext_csd[173], (unsigned int)ext_csd[174]);
    print_writeprotect_boot_status(ext_csd);

    /* Start one checked vendor-read session; no write-mode opcode is used. */
    mode_active = 1; /* Best-effort cleanup is required even after an R1 error. */
    if (diag_cmd_checked(fd, 62, 0xefac62ec, DIAG_CMD62_FLAGS) < 0) {
        failed = 1;
        goto cleanup;
    }
    if (diag_cmd_checked(fd, 62, 0x10210002, DIAG_CMD62_FLAGS) < 0) {
        failed = 1;
        goto cleanup;
    }

    if (diag_read_dword_in_mode(fd, DIAG_PCID_PTR_ADDR, &pcid_ptr) < 0) {
        failed = 1;
        goto cleanup;
    }
    printf("[RAM] pCID pointer @ 0x%08X = 0x%08" PRIX32 "\n",
           DIAG_PCID_PTR_ADDR, pcid_ptr);

    if (pcid_ptr != DIAG_PCID_SNAPSHOT) {
        fprintf(stderr,
                "[DIAG] pCID pointer differs from analyzed snapshot 0x%08X; "
                "snapshot-specific reads aborted\n",
                DIAG_PCID_SNAPSHOT);
        failed = 1;
        goto cleanup;
    }

    if (diag_read_dword_in_mode(fd, DIAG_BOOT_WP_GATE_ADDR, &boot_wp_gate) < 0 ||
        diag_read_dword_in_mode(fd, DIAG_WP_MODE_ADDR, &wp_mode0) < 0 ||
        diag_read_dword_in_mode(fd, DIAG_WP_MODE_ADDR + 4u, &wp_mode1) < 0) {
        failed = 1;
        goto cleanup;
    }

    printf("[RAM] BOOT_WP change gate @ 0x%08X = 0x%08" PRIX32
           " (zero rejects old!=new; cleared after success)\n",
           DIAG_BOOT_WP_GATE_ADDR, boot_wp_gate);
    printf("[RAM] wp_mode[0]=0x%08" PRIX32 " wp_mode[1]=0x%08" PRIX32 "\n",
           wp_mode0, wp_mode1);

    if (diag_read_dword_in_mode(fd, DIAG_EXT_CSD_ADDR, &ram_word) < 0 ||
        diag_compare_dword("EXT_CSD[0..3]", DIAG_EXT_CSD_ADDR,
                           ram_word, &ext_csd[0]) < 0) {
        failed = 1;
        goto cleanup;
    }

    if (diag_read_dword_in_mode(fd, DIAG_EXT_CSD_ADDR + 172u, &ram_word) < 0) {
        failed = 1;
        goto cleanup;
    }
    printf("[RAM] EXT_CSD[173]=0x%02" PRIX32 " [174]=0x%02" PRIX32
           " [175]=0x%02" PRIX32 "\n",
           (ram_word >> 8) & 0xFFu, (ram_word >> 16) & 0xFFu,
           (ram_word >> 24) & 0xFFu);
    if (diag_compare_dword("EXT_CSD[172..175]", DIAG_EXT_CSD_ADDR + 172u,
                           ram_word, &ext_csd[172]) < 0) {
        failed = 1;
        goto cleanup;
    }

    if (diag_read_dword_in_mode(fd, DIAG_EXT_CSD_ADDR + 192u, &ram_word) < 0 ||
        diag_compare_dword("EXT_CSD[192..195]", DIAG_EXT_CSD_ADDR + 192u,
                           ram_word, &ext_csd[192]) < 0) {
        failed = 1;
        goto cleanup;
    }
    printf("[RAM] EXT_CSD[192] EXT_CSD_REV=0x%02" PRIX32 "\n",
           ram_word & 0xFFu);

    if (diag_read_dword_in_mode(fd, DIAG_EXT_CSD_ADDR + 196u, &ram_word) < 0 ||
        diag_compare_dword("EXT_CSD[196..199]", DIAG_EXT_CSD_ADDR + 196u,
                           ram_word, &ext_csd[196]) < 0) {
        failed = 1;
        goto cleanup;
    }
    printf("[RAM] EXT_CSD[196] card type=0x%02" PRIX32 "\n",
           ram_word & 0xFFu);

cleanup:
    if (mode_active && diag_exit_cmd62(fd) < 0) {
        fprintf(stderr, "[DIAG] Failed to restore normal command handlers\n");
        failed = 1;
    }
    if (fd >= 0 && close(fd) < 0) {
        fprintf(stderr, "[DIAG] close(%s): %s\n",
                global.device, strerror(errno));
        failed = 1;
    }

    if (failed)
        fprintf(stderr, "[DIAG] Diagnostics failed; no WP/EXT_CSD modification opcode was issued\n");
    else
        printf("[DIAG] Diagnostic reads completed successfully\n");
}

static struct cli_option diag_options[] = {
    {"verbose", 0, no_argument, NULL,
     "Enable command verbose", NULL, 0, 0,
     diag_set_verbose},

    {"help", 'h', no_argument, NULL,
     "Show help", NULL, 0, 0,
     NULL},

    {NULL, 0, 0, NULL, NULL, NULL, 0, 0, NULL}
};

/* ============================================================
   COMMAND TABLE
   ============================================================ */

static struct dump_cfg dump_config;
static struct info_cfg info_config;
static struct diag_cfg diag_config;

static struct cli_command commands[] = {
    {"dump", "Dump EMMC memory",
     dump_validate,
     dump_execute,
     &dump_config,
     dump_options},
    {"diag", "Read-only EMMC SRAM/EXT_CSD diagnostics",
     diag_validate,
     diag_execute,
     &diag_config,
     diag_options},
    {"info", "Show EMMC info",
     info_validate,
     info_execute,
     &info_config,
     info_options},

    {NULL, NULL, NULL, NULL, NULL, NULL}
};

/* ============================================================
   MAIN
   ============================================================ */

int main(int argc, char **argv)
{
    display_system_banner();

    if (argc < 2)
    {
        print_global_help(argv[0], commands);
        return 1;
    }

    if (apply_option_defaults(global_options, &global) != 0)
        return 1;

    int res = parse_options(argc, argv, global_options, &global);
    if (res == 1)
    {
        print_global_help(argv[0], commands);
        return 0;
    }
    else if (res < 0)
    {
        return 1;
    }

    if (optind >= argc)
    {
        print_global_help(argv[0], commands);
        return 1;
    }

    const char *cmd_name = argv[optind++];

    for (int i = 0; commands[i].name; i++)
    {
        if (strcmp(cmd_name, commands[i].name) == 0)
        {
            struct cli_command *cmd = &commands[i];

            if (apply_option_defaults(cmd->options, cmd->config) != 0)
                return 1;

            int cmd_argc = argc - optind + 1;
            char **cmd_argv = argv + optind - 1;

            int cmd_res = parse_options(cmd_argc, cmd_argv, cmd->options, cmd->config);
            if (cmd_res == 1)
            {
                print_command_help(argv[0], cmd);
                return 0;
            }
            else if (cmd_res < 0)
            {
                return 1;
            }

            if (global.verbose)
                printf("[GLOBAL] verbose enabled\n");

            printf("[GLOBAL] device: %s\n", global.device);

            if (cmd->validate && cmd->validate(cmd->config) != 0)
                return 1;

            cmd->execute(cmd->config);
            return 0;
        }
    }

    printf("Unknown command: %s\n\n", cmd_name);
    print_global_help(argv[0], commands);
    return 1;
}