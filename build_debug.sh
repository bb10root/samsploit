#!/bin/bash
source ~/bbndk/bbndk-env_10_3_0_698.sh
ntoarmv7-gcc sdmmc.c -O3 -DNDEBUG -std=gnu99 -fomit-frame-pointer -fno-stack-protector -fPIC -fPIE -pie -I../include -I../include/mmc -O -S
python3 patch_asm.py sdmmc.s -o sdmmc_x.s -t uni.toml
ntoarmv7-as -o sdmmc.o sdmmc_x.s
ntoarmv7-ld -o sdmmc.elf sdmmc.o
ntoarmv7-objcopy -O binary sdmmc.elf sdmmc.bin
python3 bin2c.py sdmmc.bin anycmd.h
python3 ../sig_gen.py -i signatures.txt -o signatures.h
ntoarmv7-gcc patch_devb.c -O0 -DDEBUG -std=gnu99 -fomit-frame-pointer -I../include -I../include/mmc -o patch_devb
ntoarmv7-gcc patch_devb_x.c -O0 -DDEBUG -std=gnu99 -fomit-frame-pointer -I../include -I../include/mmc -o patch_devb_arm
ntoarmv7-gcc msm_emmc.c -O0 -DDEBUG -std=gnu99 -fomit-frame-pointer -I../include -I../include/mmc -o msm_emmc
ntoarmv7-gcc mmc_tool.c -O0 -DDEBUG -std=gnu99 -ffunction-sections -fdata-sections -fomit-frame-pointer -I../include -I../include/mmc -Wl,--gc-sections -o mmc_tool
gcc patch_devb_x.c -DDEBUG -O0 -I../include -I../include/mmc -o patch_devb_intel
# Cleanup intermediate files and temporary headers
rm -f sdmmc.s sdmmc_x.s sdmmc.o sdmmc.elf sdmmc.bin anycmd.h signatures.h