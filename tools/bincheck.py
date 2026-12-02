"""Exploit-mitigation + signature checks for PE / ELF / Mach-O files (runs inside gauntlet-tools).

Usage: bincheck.py <list-file> <out.json>   (list-file: one path per line)
"""

from __future__ import annotations

import json
import subprocess
import sys

import lief

lief.logging.disable()


def authenticode(path: str) -> dict:
    p = subprocess.run(["osslsigncode", "verify", "-in", path], capture_output=True, text=True, timeout=300)
    text = p.stdout + p.stderr
    if "No signature found" in text or "Unable to extract" in text:
        return {"signed": False, "valid": False}
    signer = ""
    for line in text.splitlines():
        if line.strip().startswith("Subject:") and not signer:
            signer = line.split(":", 1)[1].strip()
    return {"signed": True, "valid": p.returncode == 0, "signer": signer,
            "detail": "" if p.returncode == 0 else text.strip()[-400:]}


def pe_info(path: str, b) -> dict:
    opt = b.optional_header
    dll = lief.PE.OptionalHeader.DLL_CHARACTERISTICS
    has = lambda flag: opt.has(flag)
    managed = b.data_directory(lief.PE.DataDirectory.TYPES.CLR_RUNTIME_HEADER).size > 0
    x86 = b.header.machine == lief.PE.Header.MACHINE_TYPES.I386
    info = {
        "format": "PE", "arch": str(b.header.machine).split(".")[-1], "managed": managed,
        "is_dll": b.header.has_characteristic(lief.PE.Header.CHARACTERISTICS.DLL),
        "checks": {
            "aslr": has(dll.DYNAMIC_BASE),
            "high_entropy_va": has(dll.HIGH_ENTROPY_VA) if not x86 else None,
            "dep": has(dll.NX_COMPAT),
            "cfg": has(dll.GUARD_CF) if not managed else None,
            "safeseh": (b.has_configuration and b.load_configuration.se_handler_table != 0 or has(dll.NO_SEH)) if x86 and not managed else None,
            "force_integrity": has(dll.FORCE_INTEGRITY),
        },
    }
    try:
        ver = b.resources_manager.version
        if ver and ver.string_file_info:
            for table in ver.string_file_info.children:
                info["version_info"] = {e.key: e.value for e in table.entries}
                break
    except Exception:
        pass
    info["signature"] = authenticode(path)
    return info


def elf_info(b) -> dict:
    segs = {s.type for s in b.segments}
    syms = {s.name for s in b.dynamic_symbols}
    stack = next((s for s in b.segments if s.type == lief.ELF.Segment.TYPE.GNU_STACK), None)
    bind_now = any(e.tag == lief.ELF.DynamicEntry.TAG.BIND_NOW for e in b.dynamic_entries) or any(
        e.tag == lief.ELF.DynamicEntry.TAG.FLAGS and "BIND_NOW" in str(e) for e in b.dynamic_entries)
    relro = "full" if lief.ELF.Segment.TYPE.GNU_RELRO in segs and bind_now else (
        "partial" if lief.ELF.Segment.TYPE.GNU_RELRO in segs else "none")
    rpath = [str(e) for e in b.dynamic_entries if e.tag in (lief.ELF.DynamicEntry.TAG.RPATH, lief.ELF.DynamicEntry.TAG.RUNPATH)]
    static = not any(e.tag == lief.ELF.DynamicEntry.TAG.NEEDED for e in b.dynamic_entries)
    shared_lib = b.header.file_type == lief.ELF.Header.FILE_TYPE.DYN and not b.has_interpreter
    textrel = any(e.tag == lief.ELF.DynamicEntry.TAG.TEXTREL for e in b.dynamic_entries)
    return {
        "format": "ELF", "arch": str(b.header.machine_type).split(".")[-1],
        "is_dll": shared_lib,
        "checks": {
            # shared objects are position-independent by construction unless they carry text relocations
            "pie": (not textrel) if shared_lib else b.is_pie,
            "nx": stack is not None and not stack.has(lief.ELF.Segment.FLAGS.X),
            "relro": relro,
            "canary": None if static else any(s in syms for s in ("__stack_chk_fail", "__stack_chk_guard")),
            "fortify": None if static else any(s.endswith("_chk") and s.startswith("__") for s in syms),
        },
        "rpath": rpath,
    }


def macho_info(b) -> dict:
    return {"format": "Mach-O", "arch": str(b.header.cpu_type).split(".")[-1],
            "checks": {"pie": b.is_pie, "nx": b.has_nx, "code_signature": b.has_code_signature}}


def main() -> int:
    paths = [l.strip() for l in open(sys.argv[1]) if l.strip()]
    results = []
    for path in paths:
        try:
            b = lief.parse(path)
            if b is None:
                continue
            if isinstance(b, lief.PE.Binary):
                info = pe_info(path, b)
            elif isinstance(b, lief.ELF.Binary):
                info = elf_info(b)
            elif isinstance(b, lief.MachO.Binary):
                info = macho_info(b)
            else:
                continue
        except Exception as exc:
            info = {"error": str(exc)[:300]}
        info["path"] = path
        results.append(info)
    with open(sys.argv[2], "w") as fh:
        json.dump(results, fh, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
