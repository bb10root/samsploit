#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys

def generate_header(bin_path, out_path):
    try:
        with open(bin_path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        print(f"Error: File not found: {bin_path}")
        return

    # Шукаємо останній ненульовий байт
    last_nonzero = -1
    for i in range(len(data) - 1, -1, -1):
        if data[i] != 0x00:
            last_nonzero = i
            break

    if last_nonzero == -1:
        # Весь файл нулі
        print("Warning: Input file contains only zeros.")
        end_index = 0
    else:
        # Беремо все до останнього ненульового включно
        end_index = last_nonzero + 1

        # Вирівнюємо розмір масиву кратно 4 байтам у більшу сторону
        if end_index % 4 != 0:
            end_index = ((end_index + 3) // 4) * 4

    # Перевіряємо, чи не перевищує вирівняний індекс реальний розмір даних
    # (якщо оригінальний файл закінчувався не нулями і не був кратний 4)
    if end_index > len(data):
        end_index = len(data)

    # Генеруємо C-масив
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("#ifndef _ANYCMD_H_INCLUDED\n")
        f.write("#define _ANYCMD_H_INCLUDED\n\n")
        f.write("#include <stdint.h>\n\n")  # Додано для підтримки uint8_t
        f.write("uint8_t anycmd[] = {\n    ")

        for idx, byte in enumerate(data[:end_index]):
            f.write(f"0x{byte:02X}")
            if idx != end_index - 1:
                f.write(", ")
                if (idx + 1) % 12 == 0:  # по 12 байтів на рядок
                    f.write("\n    ")

        f.write("\n};\n\n")
        f.write("#endif\n")

    print(f"Header successfully generated: {out_path} (Size: {end_index} bytes)")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <input_bin> <output_header.h>")
        sys.exit(1)

    bin_file = sys.argv[1]
    out_file = sys.argv[2]
    generate_header(bin_file, out_file)