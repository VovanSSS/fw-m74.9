#!/usr/bin/env python3
"""Exercise the bundled Thumb payload with an I835GC02 backup and modeled flash.

Usage: python3 tests/validate_usd_patcher.py FULL.bin USD.bin
Requires Unicorn 2. No adapter or ECU access. This models successful controller
operations, not reset retention, real flash timing or reserved-slot behavior.
"""
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
from m749_image import crc32_mpeg2 as crc

USD = 0x1FFFC000
FLASH = 0x40023C00
ENTRY = 0x2001BA00
SNAPSHOT = 0x2001A000
payload = (ROOT / "java-custom-ui/src/main/resources/usd_patcher_2001ba00.bin").read_bytes()


def run(image, page, apply, status, protection=0, target=0xFFFF):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    for address, size in [(0x08000000, 0x3F0000), (USD, 4096), (0x20000000, 0x20000),
                          (0x40003000, 4096), (0x40023000, 4096), (0xE000E000, 4096),
                          (0xE0042000, 4096)]:
        cpu.mem_map(address, size)

    def word(address, value):
        cpu.mem_write(address, struct.pack("<I", value))

    cpu.mem_write(0x08000000, image)
    cpu.mem_write(USD, page)
    cpu.mem_write(ENTRY, payload)
    word(0xE0042000, 0x70084540)
    word(FLASH + 0x1C, protection)
    word(FLASH + 0x10, 0x80)
    cpu.reg_write(UC_ARM_REG_SP, 0x2001F000)
    cpu.reg_write(UC_ARM_REG_LR, 0x08001001)
    if apply:
        command = struct.pack("<7I", 0x55445341, 1, crc(page), int.from_bytes(page[16:18], "little"),
                              target, 0xE7419B2C, 0x18BE64D3)
        cpu.mem_write(0x2001B400, command + struct.pack("<I", crc(command)))

    writes = []
    pending = None

    def controller(uc, access, addr, size, value, user):
        nonlocal pending
        writes.append(addr)
        if addr == FLASH + 8 and value == 0xCDEF89AB:
            word(FLASH + 0x10, 0x200)
        elif addr == FLASH + 0x10 and value == 0x260:
            cpu.mem_write(USD, b"\xff" * 4096)
            word(FLASH + 12, 0x20)
        elif USD <= addr < USD + 4096:
            assert size == 2 and addr != USD + 16
            assert cpu.mem_read(FLASH + 0x10, 4) == struct.pack("<I", 0x210)
            # Apply hardware complement after the emulated store completes.
            pending = addr, value
            word(FLASH + 12, 0x20)
        elif addr == FLASH + 0x10 and value == 0x200 and pending:
            address, data = pending
            offset = address - USD
            if not (offset == 0x12 or 0x1C <= offset < 0x34 or 0x44 <= offset < 0x4C):
                assert data <= 255
                data |= (255 - data) << 8
            cpu.mem_write(address, struct.pack("<H", data))
            pending = None
        elif addr == 0xE000ED0C:
            assert value == 0x05FA0004
            uc.emu_stop()

    for lo, hi in [(FLASH, FLASH + 0xFF), (USD, USD + 4095), (0xE000ED0C, 0xE000ED0C)]:
        cpu.hook_add(UC_HOOK_MEM_WRITE, controller, begin=lo, end=hi)
    cpu.emu_start((ENTRY + 4 * apply) | 1, 0x08001000, timeout=10000000)
    record = cpu.mem_read(0x2001B440, 64)
    fields = struct.unpack("<16I", record)
    assert record == cpu.mem_read(0x20000040, 64)
    assert fields[15] == crc(record[:60]) and fields[2] == status, fields
    assert cpu.mem_read(0x20000100, 0x19D00) == bytes(0x19D00)
    assert fields[12] == (status == 1)
    if status in (0, 1, 2):
        assert fields[:2] == (0x55445352, 1)
        assert fields[6] == crc(page) and fields[9] == 0xFFFF
        assert fields[10:12] == (0x70084540, 0xE3186D26) and fields[14] == 0x72BA8571
        assert cpu.mem_read(SNAPSHOT, 4096) == page
    if status == 1:
        expected = page[:16] + b"\xff\xff" + page[18:]
        assert writes[-1] == 0xE000ED0C and writes.count(USD) == 1
        assert fields[3] == 6 and fields[7] == crc(expected)
        assert cpu.mem_read(USD, 4096) == expected
    else:
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x08001000
        assert not writes and cpu.mem_read(USD, 4096) == page


if __name__ == "__main__":
    image, page = (Path(arg).read_bytes() for arg in sys.argv[1:])
    assert len(image) == 0x3F0000 and len(page) == 4096
    run(image, page, False, 0)
    run(image, page, True, 1)
    run(image, page[:16] + b"\xff\xff" + page[18:], True, 2)
    run(image, page, True, 0x13, protection=2)
    run(image, b"\xff\xff" + page[2:], True, 0x13)
    run(image, page, True, 0x18, target=0x05FA)
    run(image[:0x1000] + bytes([image[0x1000] ^ 1]) + image[0x1001:], page, True, 0x20)
    print("I835 USD inspect, apply, already erased and rejection cases passed")
