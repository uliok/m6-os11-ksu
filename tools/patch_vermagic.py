#!/usr/bin/env python3
"""Rewrite a KO's vermagic for an exact kernel release (host side).

Appends a rebuilt `.modinfo` section at EOF and points `.modinfo` at it, so
no existing section offset moves. Optionally zeroes `__versions` and
`.rela__versions` sizes (the 99490 route4 loader resolves every UND through
SHN_ABS, so no CRC table is consulted).

Why: the companion `ksuhook.ko` imports only exported symbols (memcpy,
_printk, register_kprobe, __stack_chk_fail, unregister_kprobe) and therefore
needs no symbol patching -- only its vermagic (`6.1.157` vs
`6.1.157-android14-11-g84ffa64b710b`) has to match the target release.

Usage:
  patch_vermagic.py <in.ko> <out.ko> <release> [--no-versions] [--check]
Exit: 0 ok; 2 usage/format/error.
"""
import struct
import sys

SHT_NOBITS = 8


def parse_sections(b):
    if b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        raise ValueError("not ELF64 little-endian")
    e_shoff, = struct.unpack_from("<Q", b, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x3A)
    if e_shoff + e_shentsize * e_shnum > len(b):
        raise ValueError("section headers out of bounds")
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size, link, info, align, entsize = \
            struct.unpack_from("<IIQQQQIIQQ", b, off)
        secs.append(dict(hdr=off, name=name, typ=typ, flags=flags, addr=addr,
                         offset=offset, size=size, link=link, info=info,
                         align=align, entsize=entsize))
    shstr = secs[e_shstrndx]

    def sname(s):
        p = shstr["offset"] + s["name"]
        e = b.find(b"\0", p)
        return b[p:e].decode("latin1")

    for s in secs:
        s["sname"] = sname(s)
    return e_shoff, e_shentsize, secs


def find_sec(secs, name):
    for s in secs:
        if s["sname"] == name:
            return s
    return None


def set_sec_field(b, s, field_off, fmt, value):
    struct.pack_into(fmt, b, s["hdr"] + field_off, value)


def main():
    args = sys.argv[1:]
    check = "--check" in args
    no_versions = "--no-versions" in args
    args = [a for a in args if not a.startswith("--")]
    if len(args) == 2 and check:
        src, release = args
        dst = None
    elif len(args) == 3:
        src, dst, release = args
    else:
        print(__doc__, file=sys.stderr)
        return 2
    b = bytearray(open(src, "rb").read())
    try:
        e_shoff, e_shentsize, secs = parse_sections(b)
    except Exception as e:
        print(f"[-] parse {src}: {e}", file=sys.stderr)
        return 2
    mod = find_sec(secs, ".modinfo")
    if not mod or mod["typ"] != 1:
        print("[-] no PROGBITS .modinfo", file=sys.stderr)
        return 2
    off, size = mod["offset"], mod["size"]
    if off + size > len(b):
        print("[-] .modinfo out of bounds", file=sys.stderr)
        return 2
    sec = bytes(b[off:off + size])
    pos = 0
    replaced = False
    while pos < len(sec):
        end = sec.find(b"\0", pos)
        if end < 0:
            end = len(sec)
        entry = sec[pos:end]
        if entry.startswith(b"vermagic="):
            old = entry[len(b"vermagic="):].decode("latin1")
            flags = old.split(" ", 1)[1] if " " in old else "SMP"
            new = f"{release} {flags}"
            rebuilt = bytearray(sec[:pos])
            rebuilt += b"vermagic=" + new.encode()
            rebuilt += sec[end:]
            print(f"[*] vermagic: {old} -> {new}")
            if check:
                return 0
            while len(b) % 8:
                b.append(0)
            new_off = len(b)
            b.extend(rebuilt)
            set_sec_field(b, mod, 24, "<Q", new_off)
            set_sec_field(b, mod, 32, "<Q", len(rebuilt))
            set_sec_field(b, mod, 48, "<Q", 8)
            replaced = True
            break
        pos = end + 1
    if not replaced:
        print("[-] no vermagic= entry in .modinfo", file=sys.stderr)
        return 2
    if no_versions:
        for nm in ("__versions", ".rela__versions"):
            s = find_sec(secs, nm)
            if s:
                # header field 32 = sh_size; .rela__versions has sh_entsize too
                set_sec_field(b, s, 32, "<Q", 0)
    if check:
        return 0
    assert dst is not None
    tmp = dst + ".tmp"
    open(tmp, "wb").write(b)
    import os
    os.replace(tmp, dst)
    print(f"PATH={dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
