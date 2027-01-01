/*
 * Copyright (c) 2026 Oleksandr <oleksandr@e.email>
 *
 * This source code is licensed under the terms found in the LICENSE file
 * in the root directory of this source tree.
 */

#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

/* Припускаємо, що ці типи визначені в заголовках */
#include <mmc/sim_sdmmc.h>
#include <mmc_internal.h>
#include <mmc/ntocam.h>
#include <mmc/sim.h>
#include <mmc_shared.h>

#define SDIO_TIME_DEFAULT 1000
#define SLOG_DEBUG 1        // Рівень деталізації
#define MY_MODULE_ID 0x8000 // Довільний ID для фільтрації в sloginfo

#define DEBUG_LOG(fmt, ...) \
    if (_cam_slogf)         \
    _cam_slogf(MY_MODULE_ID, 1, 0, SLOG_DEBUG, "[SDMMC_RAW] " fmt, ##__VA_ARGS__)
/* Визначення прототипів функцій через покажчики (Hardcoded адреси) */
typedef int (*sdmmc_unit_ready_t)(SIM_HBA *, CCB_SCSIIO *);
typedef struct sdio_cmd *(*sdio_alloc_cmd_t)(void);
typedef void (*sdio_free_cmd_t)(struct sdio_cmd *);
typedef int (*sdio_setup_cmd_t)(struct sdio_cmd *, uint32_t, int, int);
typedef int (*sdio_setup_cmd_io_t)(struct sdio_cmd *, uint32_t, int, int, void *, int, void *);
typedef int (*sdio_send_cmd_t)(struct sdio_device *, struct sdio_cmd *, void (*)(struct sdio_device *, struct sdio_cmd *, void *), uint32_t, int);
typedef void *(*sdio_alloc_t)(int);
typedef void (*sdio_free_t)(void *, int);
typedef void (*memcpy_t)(void *__dest, const void *__src, size_t __n);
typedef ssize_t (*cam_slogf_t)(int opcode, int severity, int verbosity, int vlevel, char *fmt, ...);
typedef int (*_sdio_synchronize_t)(struct sdio_device *device, int io, int ncmds);
typedef int (*sdio_set_partition_t)(struct sdio_device *device, uint32_t partition);
typedef int (*mmc_init_device_t)(sdio_hc_t *hc, uint32_t ocr, int flgs);

/* Адреси функцій (Thumb mode +1) */
static memcpy_t _memcpy = (memcpy_t)(0x6048);
static cam_slogf_t _cam_slogf = (cam_slogf_t)((0x27cc));
static sdio_alloc_t sdio_alloc = (sdio_alloc_t)(0xbfde);
static sdio_free_t sdio_free = (sdio_free_t)(0x6ec1);
static sdio_alloc_cmd_t sdio_alloc_cmd = (sdio_alloc_cmd_t)(0x6910);
static sdio_free_cmd_t sdio_free_cmd = (sdio_free_cmd_t)(0xd8f5);
static sdio_setup_cmd_t sdio_setup_cmd = (sdio_setup_cmd_t)(0x7758);
static sdio_setup_cmd_io_t sdio_setup_cmd_io = (sdio_setup_cmd_io_t)(0x848a);
static sdio_send_cmd_t sdio_send_cmd = (sdio_send_cmd_t)(0xea33);
static sdmmc_unit_ready_t sdmmc_unit_ready = (sdmmc_unit_ready_t)(0x632);
static _sdio_synchronize_t _sdio_synchronize = (_sdio_synchronize_t)(0x5035);
static sdio_set_partition_t sdio_set_partition = (sdio_set_partition_t)(0x7632);
static mmc_init_device_t mmc_init_device = (mmc_init_device_t)(0x13d7);

int sdmmc_raw_cmd_devctl(SIM_HBA *hba, CCB_DEVCTL *ccb)
{
    SIM_SDMMC_EXT *ext;
    struct sdio_device *dev;
    sdio_cmd_t *cmd = NULL;
    sdio_sge_t sge;
    sdmmc_raw_cmd_t *req;

    uint8_t *data_buffer = NULL;
    int data_size = 0;
    int ret = EOK;
    uint32_t flags;
    int available_payload = 0;
    uint8_t *payload;

    /* 1. Базова валідація вхідних параметрів.
     * ВАЖЛИВО: якщо ccb == NULL, писати в ccb->cam_devctl_status не можна —
     * це був NULL pointer dereference у вихідній версії. */
    if (!ccb)
    {
        // DEBUG_LOG("ccb == NULL\n");
        return CAM_REQ_CMP;
    }
    if (!hba)
    {
        ccb->cam_devctl_status = EINVAL;
        return CAM_REQ_CMP;
    }

    if (!ccb->cam_devctl_data || ccb->cam_devctl_size < sizeof(sdmmc_raw_cmd_t))
    {
        ccb->cam_devctl_status = EINVAL;
        return CAM_REQ_CMP;
    }

    ext = (SIM_SDMMC_EXT *)hba->ext;
    if (!ext || !ext->device)
    {
        ccb->cam_devctl_status = ENODEV;
        return CAM_REQ_CMP;
    }

    dev = (struct sdio_device *)ext->device;
    req = (sdmmc_raw_cmd_t *)ccb->cam_devctl_data;
    payload = (uint8_t *)(req + 1); /* обчислюємо один раз замість двох */

    if (req->cmd_idx & SDMMC_INTERNAL_FUNC_MASK)
    {
        /* Виконуємо внутрішню логіку */
        uint32_t internal_cmd = GET_INTERNAL_CMD(req->cmd_idx);

        switch (internal_cmd)
        {
        case FUNC_SDIO_SYNCHRONIZE:
            ret = _sdio_synchronize(dev, req->p.func.param1, req->p.func.param2);
            break;
        case FUNC_SDIO_SET_PARTITION:
            ret = sdio_set_partition(dev, req->p.func.param1);
            break;
        case FUNC_MMC_INIT_DEVICE:
            if (!dev->hc)
            {
                ret = ENODEV;
                break;
            }
            ret = mmc_init_device(dev->hc, req->p.func.param1, req->p.func.param2);
            break;
        default:
            ret = ENOSYS; /* Function not implemented */
            break;
        }
    }
    else
    {
        /* 2. Перевірка готовності пристрою */
/*
        if (sdmmc_unit_ready(hba, (CCB_SCSIIO *)ccb) != CAM_REQ_CMP)
        {
            ccb->cam_devctl_status = EIO;
            return CAM_REQ_CMP;
        }
*/
        /* 3. Валідація команди */
        if (req->cmd_idx > 255)
        {
            ccb->cam_devctl_status = EINVAL;
            return CAM_REQ_CMP;
        }

        /* 4. Алокація команди */
        cmd = sdio_alloc_cmd();
        if (!cmd)
        {
            ccb->cam_devctl_status = ENOMEM;
            return CAM_REQ_CMP;
        }

        /* 5. Налаштування прапорців (SCF_*) */
        flags = req->p.mmc.cmd_flags;
        sdio_setup_cmd(cmd, flags, req->cmd_idx, req->p.mmc.cmd_arg);

        /* 6. Обробка даних (якщо ADTC) */
        if (req->p.mmc.data_dir != SDMMC_RAW_DATA_NONE)
        {
            /* Валідація розміру блоку та кількості блоків */
            if (req->p.mmc.blocksize == 0 || req->p.mmc.blocks == 0)
            {
                ret = EINVAL;
                goto cleanup;
            }

            data_size = req->p.mmc.blocksize * req->p.mmc.blocks;

            /* Перевірка розумного максимального розміру (наприклад, 16MB) */
            if (data_size > (16 * 1024 * 1024))
            {
                ret = EINVAL;
                goto cleanup;
            }

            data_buffer = sdio_alloc(data_size);
            if (!data_buffer)
            {
                ret = ENOMEM;
                goto cleanup;
            }

            available_payload = (int)ccb->cam_devctl_size - (int)sizeof(sdmmc_raw_cmd_t);

            if (available_payload < 0 || data_size > available_payload)
            {
                ret = EINVAL;
                goto cleanup;
            }

            if (req->p.mmc.data_dir == SDMMC_RAW_DATA_WRITE)
            {
                _memcpy(data_buffer, payload, data_size);
            }

            memset(&sge, 0, sizeof(sge));
            sge.sg_count = data_size;
            sge.sg_address = SDIO_DATA_PTR_P(data_buffer);

            sdio_setup_cmd_io(cmd,
                              (req->p.mmc.data_dir == SDMMC_RAW_DATA_READ) ? SCF_DIR_IN : SCF_DIR_OUT,
                              req->p.mmc.blocks,
                              req->p.mmc.blocksize,
                              &sge, 1, NULL);
        }

        /* 7. Відправка команди (синхронно) */
        ret = sdio_send_cmd(dev, cmd, NULL,
                            (req->p.mmc.timeout_ms ? req->p.mmc.timeout_ms : SDIO_TIME_DEFAULT),
                            0);

        /* 8. Обробка результату */
        if (ret == EOK)
        {
            /* Копіюємо всі 4 слова відповіді */
            _memcpy(req->rsp, cmd->rsp, sizeof(req->rsp));

            /* Якщо це було читання — копіюємо дані користувачу */
            if (req->p.mmc.data_dir == SDMMC_RAW_DATA_READ && data_buffer)
            {
                if (data_size <= available_payload)
                {
                    _memcpy(payload, data_buffer, data_size);
                }
                else
                {
                    /* Не повинно статись, бо перевірили раніше — захист про всяк випадок */
                    // DEBUG_LOG("unexpected data_size %d > available_payload %d\n",
                    //           data_size, available_payload);
                    ret = EOVERFLOW;
                }
            }
        }
        else if (ret != ETIMEDOUT)
        {
            /* Конвертуємо інші помилки в загальну помилку I/O */
            // DEBUG_LOG("sdio_send_cmd failed, ret=%d -> EIO\n", ret);
            ret = EIO;
        }
        /* Якщо ret == ETIMEDOUT, залишаємо як є */

    cleanup:
        /* 9. Безпечне звільнення ресурсів */
        if (data_buffer)
        {
            sdio_free(data_buffer, data_size);
        }
        if (cmd)
        {
            sdio_free_cmd(cmd);
        }
    }

    ccb->cam_devctl_status = ret;
    return CAM_REQ_CMP;
}