#!/usr/bin/env python3
"""
Samsung Android Kernel Analyzer for SM-X216B (ARM64 / GKI)
- Unpacks Android boot.img (header versions v0..v4) or reads raw/compressed ARM64 Image
- Extracts kernel banner, Linux release, GKI/KMI version, ARM64 Image header
- Extracts ikconfig (IKCFG_ST .. IKCFG_ED) directly from kernel Image
- Runs kallsyms-finder & vmlinux-to-elf (when installed) to produce ELF & full symbol map
- Audits security hardening & Samsung KNOX/RKP/DEFEX features
- Extracts key symbol addresses/offsets and generates report.md, summary.json, and kernel_info.h
"""

from __future__ import annotations

import argparse
import gzip
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any


ARM64_MAGIC = b"ARM\x64"
ANDROID_BOOT_MAGIC = b"ANDROID!"

SECURITY_CONFIGS = [
    ("CONFIG_RANDOMIZE_BASE", "KASLR (Kernel Address Space Layout Randomization)"),
    ("CONFIG_UNMAP_KERNEL_AT_EL0", "KPTI (Meltdown / EL0 Kernel Unmapping)"),
    ("CONFIG_SECURITY_SELINUX", "SELinux Mandatory Access Control"),
    ("CONFIG_CFI_CLANG", "Clang Control Flow Integrity (CFI)"),
    ("CONFIG_CFI_PERMISSIVE", "CFI Permissive Mode (should be disabled in prod)"),
    ("CONFIG_SHADOW_CALL_STACK", "Shadow Call Stack (SCS)"),
    ("CONFIG_ARM64_PTR_AUTH", "ARM64 Pointer Authentication (PAC)"),
    ("CONFIG_ARM64_BTI_KERNEL", "ARM64 Branch Target Identification (BTI)"),
    ("CONFIG_STRICT_KERNEL_RWX", "Strict Kernel RWX Memory Permissions"),
    ("CONFIG_STRICT_MODULE_RWX", "Strict Module RWX Permissions"),
    ("CONFIG_HARDENED_USERCOPY", "Hardened Usercopy"),
    ("CONFIG_FORTIFY_SOURCE", "FORTIFY_SOURCE"),
    ("CONFIG_INIT_ON_ALLOC_DEFAULT_ON", "Zero-init Heap Allocations on Alloc"),
    ("CONFIG_KALLSYMS", "Kernel Symbol Table (kallsyms)"),
    ("CONFIG_KALLSYMS_ALL", "All Kernel Symbols Exported"),
    ("CONFIG_IKCONFIG", "In-Kernel .config (ikconfig)"),
    ("CONFIG_MODULES", "Loadable Kernel Modules (LKM)"),
    ("CONFIG_MODULE_SIG_FORCE", "Enforced Kernel Module Signatures"),
    ("CONFIG_BPF_SYSCALL", "eBPF Syscall Support"),
    ("CONFIG_IO_URING", "io_uring Subsystem"),
    ("CONFIG_USERFAULTFD", "userfaultfd Support"),
    ("CONFIG_KPROBES", "Kprobes Support"),
    ("CONFIG_UH", "Samsung Hypervisor (uH / RKP)"),
    ("CONFIG_UH_RKP", "Samsung Real-time Kernel Protection (RKP)"),
    ("CONFIG_UH_LKMAUTH", "Samsung LKM Authentication"),
    ("CONFIG_SECURITY_DEFEX", "Samsung DEFEX Exploit Mitigation"),
    ("CONFIG_PROCA", "Samsung Process Authenticator (PROCA)"),
    ("CONFIG_FIVE", "Samsung File-based Integrity Verification (FIVE)"),
    ("CONFIG_KDP", "Samsung Kernel Data Protection (KDP)"),
    ("CONFIG_KDP_CRED", "Samsung KDP Credential Protection"),
    ("CONFIG_KDP_NS", "Samsung KDP Namespace Protection"),
]

WATCH_SYMBOLS = [
    "_text",
    "_stext",
    "_etext",
    "__init_begin",
    "_sdata",
    "_edata",
    "_end",
    "linux_banner",
    "init_task",
    "init_cred",
    "init_uts_ns",
    "selinux_state",
    "avc_denied",
    "sys_call_table",
    "commit_creds",
    "prepare_kernel_cred",
    "override_creds",
    "revert_creds",
    "kallsyms_lookup_name",
    "modprobe_path",
    "core_pattern",
    "security_ops",
    "rkp_ro_alloc",
    "defex_syscall_enter",
]


def decode_os_version(raw: int) -> dict[str, Any]:
    if raw == 0:
        return {"raw": 0, "os_version": "unspecified", "patch_level": "unspecified"}
    os_ver = raw >> 11
    patch = raw & 0x7FF
    major = (os_ver >> 14) & 0x7F
    minor = (os_ver >> 7) & 0x7F
    sub = os_ver & 0x7F
    year = ((patch >> 4) & 0x7F) + 2000
    month = patch & 0xF
    return {
        "raw": raw,
        "os_version": f"{major}.{minor}.{sub}",
        "patch_level": f"{year:04d}-{month:02d}",
    }


def parse_boot_img(boot_path: Path, out_dir: Path) -> tuple[dict[str, Any], bytes]:
    data = boot_path.read_bytes()
    if data[:8] != ANDROID_BOOT_MAGIC:
        raise ValueError(f"{boot_path} does not have ANDROID! boot magic")

    header_version = struct.unpack_from("<I", data, 40)[0]
    info: dict[str, Any] = {
        "source_file": boot_path.name,
        "file_size": len(data),
        "header_version": header_version,
    }

    if header_version >= 3:
        kernel_size, ramdisk_size, os_ver_raw, header_size = struct.unpack_from("<4I", data, 8)
        cmdline = data[44 : 44 + 1536].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        page_size = 4096
        kernel_offset = page_size
        ramdisk_offset = page_size + ((kernel_size + page_size - 1) // page_size) * page_size
        info.update(
            {
                "page_size": page_size,
                "header_size": header_size,
                "kernel_size": kernel_size,
                "ramdisk_size": ramdisk_size,
                "cmdline": cmdline,
                **decode_os_version(os_ver_raw),
            }
        )
        if header_version >= 4 and len(data) >= 1584:
            sig_size = struct.unpack_from("<I", data, 1580)[0]
            info["signature_size"] = sig_size
    else:
        (
            kernel_size,
            kernel_addr,
            ramdisk_size,
            ramdisk_addr,
            second_size,
            second_addr,
            tags_addr,
            page_size,
            _hdr_ver,
            os_ver_raw,
        ) = struct.unpack_from("<10I", data, 8)
        name = data[48:64].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        cmdline = data[64:576].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        kernel_offset = page_size
        ramdisk_offset = page_size + ((kernel_size + page_size - 1) // page_size) * page_size
        info.update(
            {
                "page_size": page_size,
                "kernel_size": kernel_size,
                "kernel_addr": hex(kernel_addr),
                "ramdisk_size": ramdisk_size,
                "ramdisk_addr": hex(ramdisk_addr),
                "second_size": second_size,
                "tags_addr": hex(tags_addr),
                "board_name": name,
                "cmdline": cmdline,
                **decode_os_version(os_ver_raw),
            }
        )

    kernel_blob = data[kernel_offset : kernel_offset + kernel_size]
    if ramdisk_size > 0 and ramdisk_offset + ramdisk_size <= len(data):
        (out_dir / "ramdisk.bin").write_bytes(data[ramdisk_offset : ramdisk_offset + ramdisk_size])

    return info, kernel_blob


def decompress_kernel_if_needed(blob: bytes) -> tuple[bytes, str]:
    if len(blob) >= 0x40 and blob[0x38:0x3C] == ARM64_MAGIC:
        return blob, "uncompressed"

    # Gzip
    if blob[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(blob), "gzip"
        except Exception:
            pass

    # XZ
    if blob[:6] == b"\xfd7zXZ\x00":
        try:
            return lzma.decompress(blob), "xz"
        except Exception:
            pass

    # LZ4 frame or legacy
    if blob[:4] in (b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18") and shutil.which("lz4"):
        proc = subprocess.run(["lz4", "-dc"], input=blob, capture_output=True)
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout, "lz4"

    # Zstd
    if blob[:4] == b"\x28\xb5\x2f\xfd" and shutil.which("zstd"):
        proc = subprocess.run(["zstd", "-dc"], input=blob, capture_output=True)
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout, "zstd"

    # Fallback: scan for embedded gzip header (e.g. Image.gz-dtb)
    gz_idx = blob.find(b"\x1f\x8b\x08")
    if 0 <= gz_idx < 0x10000:
        try:
            dec = zlib.decompress(blob[gz_idx:], 16 + zlib.MAX_WBITS)
            if len(dec) >= 0x40 and dec[0x38:0x3C] == ARM64_MAGIC:
                return dec, "gzip-embedded"
        except Exception:
            pass

    return blob, "raw-unknown"


def parse_arm64_header(image: bytes) -> dict[str, Any]:
    if len(image) < 0x40 or image[0x38:0x3C] != ARM64_MAGIC:
        return {"valid_arm64_image": False, "size": len(image)}
    code0, code1, text_offset, image_size, flags = struct.unpack_from("<IIQQQ", image, 0)
    page_size_code = (flags >> 1) & 0x3
    page_sizes = {0: "unspecified", 1: "4KB", 2: "16KB", 3: "64KB"}
    return {
        "valid_arm64_image": True,
        "size": len(image),
        "code0": hex(code0),
        "code1": hex(code1),
        "text_offset": hex(text_offset),
        "image_size": hex(image_size),
        "flags": hex(flags),
        "endianness": "big-endian" if (flags & 1) else "little-endian",
        "kernel_page_size": page_sizes.get(page_size_code, "unknown"),
    }


def extract_banner_and_kmi(image: bytes) -> dict[str, Any]:
    m = re.search(rb"Linux version [^\x00\r\n]{10,300}", image)
    banner = m.group(0).decode("utf-8", errors="replace").strip() if m else ""
    release = "unknown"
    kmi = "unknown"
    compiler = "unknown"

    if banner:
        rel_m = re.match(r"Linux version ([^\s]+)", banner)
        if rel_m:
            release = rel_m.group(1)
        kmi_m = re.search(r"android\d+-\d+(?:-[^\s-]+)?", banner)
        if kmi_m:
            kmi = kmi_m.group(0)
        cc_m = re.search(r"\(([^)]*(?:clang|gcc)[^)]*)\)", banner, re.IGNORECASE)
        if cc_m:
            compiler = cc_m.group(1)

    return {
        "banner": banner,
        "release": release,
        "gki_kmi": kmi,
        "compiler": compiler,
    }


def extract_ikconfig(image: bytes) -> str | None:
    start = image.find(b"IKCFG_ST")
    if start == -1:
        return None
    gz_start = start + 8
    end = image.find(b"IKCFG_ED", gz_start)
    chunk = image[gz_start:end] if end != -1 else image[gz_start:]
    try:
        return zlib.decompress(chunk, 16 + zlib.MAX_WBITS).decode("utf-8", errors="replace")
    except Exception:
        try:
            return gzip.decompress(chunk).decode("utf-8", errors="replace")
        except Exception:
            return None


def parse_ikconfig_map(ikconfig_text: str | None) -> dict[str, str]:
    cfg: dict[str, str] = {}
    if not ikconfig_text:
        return cfg
    for line in ikconfig_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("# CONFIG_") and line.endswith(" is not set"):
            key = line[2 : -len(" is not set")]
            cfg[key] = "n"
        elif line.startswith("CONFIG_") and "=" in line:
            k, v = line.split("=", 1)
            cfg[k] = v
    return cfg


def run_vmlinux_to_elf(kernel_path: Path, out_dir: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "elf_created": False,
        "elf_path": None,
        "total_symbols": 0,
        "tool_log": "",
    }
    elf_path = out_dir / "vmlinux.elf"
    kallsyms_path = out_dir / "kallsyms.txt"

    v2e = shutil.which("vmlinux-to-elf")
    if v2e:
        proc = subprocess.run(
            [v2e, str(kernel_path), str(elf_path)],
            capture_output=True,
            text=True,
        )
        result["tool_log"] = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 0 and elf_path.exists():
            result["elf_created"] = True
            result["elf_path"] = str(elf_path)

    # Prefer nm on generated ELF; fallback to kallsyms-finder
    nm_bin = shutil.which("aarch64-linux-gnu-nm") or shutil.which("nm")
    if result["elf_created"] and nm_bin:
        proc = subprocess.run([nm_bin, "-n", str(elf_path)], capture_output=True, text=True)
        if proc.returncode == 0 and proc.stdout.strip():
            kallsyms_path.write_text(proc.stdout, encoding="utf-8")
            result["total_symbols"] = len(proc.stdout.splitlines())
            return result

    kf = shutil.which("kallsyms-finder")
    if kf:
        proc = subprocess.run([kf, str(kernel_path)], capture_output=True, text=True)
        if proc.returncode == 0 and proc.stdout.strip():
            kallsyms_path.write_text(proc.stdout, encoding="utf-8")
            result["total_symbols"] = sum(
                1 for ln in proc.stdout.splitlines() if re.match(r"^[0-9a-fA-F]{8,16}\s+\S\s+\S+", ln)
            )

    return result


def parse_watch_symbols(kallsyms_path: Path) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    if not kallsyms_path.exists():
        return found

    watch_set = set(WATCH_SYMBOLS)
    pattern = re.compile(r"^([0-9a-fA-F]{8,16})\s+([A-Za-z?])\s+(\S+)")
    for line in kallsyms_path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = pattern.match(line.strip())
        if not m:
            continue
        addr_hex, sym_type, sym_name = m.groups()
        if sym_name in watch_set and sym_name not in found:
            found[sym_name] = {
                "address": int(addr_hex, 16),
                "address_hex": f"0x{int(addr_hex, 16):016x}",
                "type": sym_type,
            }

    base = None
    for candidate in ("_text", "_stext"):
        if candidate in found:
            base = found[candidate]["address"]
            break

    if base is not None:
        for sym_data in found.values():
            offset = sym_data["address"] - base
            sym_data["offset_from_text"] = offset
            sym_data["offset_hex"] = f"0x{offset:x}" if offset >= 0 else f"-0x{-offset:x}"

    return found


def extract_interesting_strings(image: bytes, out_path: Path) -> list[str]:
    patterns = [
        rb"Linux version [^\x00\r\n]{10,250}",
        rb"android\d+-\d+-[^\x00\r\n\s]{2,80}",
        rb"SM-X216B[^\x00\r\n]{0,80}",
        rb"samsung[^\x00\r\n]{0,80}",
        rb"knox[^\x00\r\n]{0,80}",
        rb"defex[^\x00\r\n]{0,80}",
        rb"selinux[^\x00\r\n]{0,80}",
        rb"init_boot|vendor_boot|vbmeta|avb_version[^\x00\r\n]{0,80}",
    ]
    hits: list[str] = []
    seen: set[str] = set()
    for pat in patterns:
        for m in re.finditer(pat, image, flags=re.IGNORECASE):
            s = m.group(0).decode("utf-8", errors="replace").strip()
            if s and s not in seen and len(hits) < 120:
                seen.add(s)
                hits.append(s)
    out_path.write_text("\n".join(hits) + ("\n" if hits else ""), encoding="utf-8")
    return hits


def generate_c_header(
    out_path: Path,
    model: str,
    csc: str,
    firmware: str,
    boot_info: dict[str, Any],
    kernel_meta: dict[str, Any],
    arm64_hdr: dict[str, Any],
    symbols: dict[str, dict[str, Any]],
) -> None:
    def c_escape(val: str) -> str:
        return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")

    lines = [
        "/* Auto-generated by scripts/analyze_kernel.py - DO NOT EDIT MANUALLY */",
        "#ifndef SAMSUNG_KERNEL_INFO_H",
        "#define SAMSUNG_KERNEL_INFO_H",
        "",
        "#include <stdint.h>",
        "",
        f'#define KERNEL_DEVICE_MODEL      "{c_escape(model)}"',
        f'#define KERNEL_REGION_CSC        "{c_escape(csc)}"',
        f'#define KERNEL_FIRMWARE_VERSION  "{c_escape(firmware)}"',
        f'#define KERNEL_RELEASE_STR       "{c_escape(kernel_meta.get("release", "unknown"))}"',
        f'#define KERNEL_GKI_KMI_STR       "{c_escape(kernel_meta.get("gki_kmi", "unknown"))}"',
        f'#define KERNEL_BANNER_STR        "{c_escape(kernel_meta.get("banner", ""))}"',
        f'#define KERNEL_OS_VERSION_STR    "{c_escape(str(boot_info.get("os_version", "unknown")))}"',
        f'#define KERNEL_PATCH_LEVEL_STR   "{c_escape(str(boot_info.get("patch_level", "unknown")))}"',
        f'#define KERNEL_PAGE_SIZE_STR     "{c_escape(str(arm64_hdr.get("kernel_page_size", "unknown")))}"',
        f'#define KERNEL_IMAGE_SIZE_BYTES  {int(arm64_hdr.get("size", 0))}ULL',
        "",
        "/* Extracted kallsyms addresses & relative offsets from _text */",
    ]

    for sym_name in WATCH_SYMBOLS:
        macro = re.sub(r"[^A-Za-z0-9_]", "_", sym_name).upper()
        if sym_name in symbols:
            addr = symbols[sym_name]["address"]
            lines.append(f"#define KSYM_ADDR_{macro}  0x{addr:016x}ULL")
            if "offset_from_text" in symbols[sym_name] and symbols[sym_name]["offset_from_text"] >= 0:
                off = symbols[sym_name]["offset_from_text"]
                lines.append(f"#define KSYM_OFF_{macro}   0x{off:x}ULL")

    lines.extend(["", "#endif /* SAMSUNG_KERNEL_INFO_H */", ""])
    out_path.write_text("\n".join(lines), encoding="utf-8")


def generate_markdown_report(
    out_path: Path,
    model: str,
    csc: str,
    firmware: str,
    boot_info: dict[str, Any],
    compression: str,
    arm64_hdr: dict[str, Any],
    kernel_meta: dict[str, Any],
    ikconfig_map: dict[str, str],
    elf_info: dict[str, Any],
    symbols: dict[str, dict[str, Any]],
) -> None:
    md: list[str] = [
        f"# Samsung Kernel Analysis Report — `{model}` (`{csc}`)",
        "",
        "## 1. Firmware & Boot Image Metadata",
        "",
        "| Property | Value |",
        "| --- | --- |",
        f"| Device Model | `{model}` |",
        f"| Region (CSC) | `{csc}` |",
        f"| Firmware Build | `{firmware}` |",
        f"| Boot Header Version | `{boot_info.get('header_version', 'raw Image')}` |",
        f"| Android OS / Patch Level | `{boot_info.get('os_version', 'n/a')}` / `{boot_info.get('patch_level', 'n/a')}` |",
        f"| Kernel Compression | `{compression}` |",
        f"| Uncompressed Kernel Size | `{arm64_hdr.get('size', 0):,}` bytes |",
        f"| ARM64 Header Valid | `{arm64_hdr.get('valid_arm64_image', False)}` (page size: `{arm64_hdr.get('kernel_page_size', 'unknown')}`) |",
        f"| Boot Cmdline | `{boot_info.get('cmdline', '') or '(empty / in vendor_boot)'}` |",
        "",
        "## 2. Kernel Version, GKI & Compiler",
        "",
        "| Property | Value |",
        "| --- | --- |",
        f"| Linux Release | `{kernel_meta.get('release', 'unknown')}` |",
        f"| GKI / KMI Tag | `{kernel_meta.get('gki_kmi', 'unknown')}` |",
        f"| Compiler | `{kernel_meta.get('compiler', 'unknown')}` |",
        f"| `ikconfig` Extracted | `{len(ikconfig_map) > 0}` ({len(ikconfig_map)} options) |",
        f"| `vmlinux.elf` Created | `{elf_info.get('elf_created', False)}` |",
        f"| Total `kallsyms` Symbols | `{elf_info.get('total_symbols', 0):,}` |",
        "",
    ]

    if kernel_meta.get("banner"):
        md.extend([
            "```text",
            kernel_meta["banner"],
            "```",
            "",
        ])

    md.extend([
        "## 3. Security Mitigations & Samsung Hardening (`ikconfig`)",
        "",
    ])
    if ikconfig_map:
        md.extend([
            "| Config Option | Value | Description |",
            "| --- | --- | --- |",
        ])
        for key, desc in SECURITY_CONFIGS:
            val = ikconfig_map.get(key, "absent")
            md.append(f"| `{key}` | `{val}` | {desc} |")
    else:
        md.append("> `IKCFG_ST` was not found in the kernel image (`CONFIG_IKCONFIG` may be disabled).")

    md.extend([
        "",
        "## 4. Key Kernel Symbols & Offsets (`kallsyms`)",
        "",
    ])
    if symbols:
        md.extend([
            "| Symbol | Type | Address | Offset from `_text` |",
            "| --- | --- | --- | --- |",
        ])
        for name in WATCH_SYMBOLS:
            if name in symbols:
                s = symbols[name]
                md.append(
                    f"| `{name}` | `{s['type']}` | `{s['address_hex']}` | `{s.get('offset_hex', 'n/a')}` |"
                )
    else:
        md.append("> No watch symbols were parsed (check `kallsyms.txt` or `vmlinux-to-elf` output).")

    md.append("")
    out_path.write_text("\n".join(md), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze Samsung Android boot/kernel image")
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--model", default="SM-X216B")
    parser.add_argument("--csc", default="EGY")
    parser.add_argument("--firmware", default="X216BXXSEEZK3/X216BOJMEEZK3/X216BXXSEEZK2/X216BXXSEEZK3")
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)

    # Locate boot.img or raw kernel Image inside input-dir
    candidates = sorted(args.input_dir.iterdir()) if args.input_dir.exists() else []
    boot_path = next((p for p in candidates if p.name == "boot.img"), None)
    if boot_path is None:
        boot_path = next(
            (p for p in candidates if p.is_file() and p.read_bytes()[:8] == ANDROID_BOOT_MAGIC),
            None,
        )

    boot_info: dict[str, Any] = {}
    if boot_path is not None:
        print(f"[*] Unpacking Android boot image: {boot_path}")
        boot_info, kernel_blob = parse_boot_img(boot_path, args.output_dir)
    else:
        raw_img = next((p for p in candidates if p.is_file()), None)
        if raw_img is None:
            raise FileNotFoundError(f"No boot.img or kernel Image found in {args.input_dir}")
        print(f"[*] Reading raw/compressed kernel image directly: {raw_img}")
        boot_info = {"source_file": raw_img.name, "header_version": "raw"}
        kernel_blob = raw_img.read_bytes()

    (args.output_dir / "boot_info.json").write_text(
        json.dumps(boot_info, indent=2), encoding="utf-8"
    )

    kernel_image, compression = decompress_kernel_if_needed(kernel_blob)
    kernel_path = args.output_dir / "Image"
    kernel_path.write_bytes(kernel_image)
    print(f"[*] Kernel Image extracted: {len(kernel_image):,} bytes (compression={compression})")

    arm64_hdr = parse_arm64_header(kernel_image)
    kernel_meta = extract_banner_and_kmi(kernel_image)

    ikconfig_text = extract_ikconfig(kernel_image)
    if ikconfig_text:
        (args.output_dir / "ikconfig.txt").write_text(ikconfig_text, encoding="utf-8")
        print("[*] Extracted ikconfig.txt successfully")
    else:
        (args.output_dir / "ikconfig.txt").write_text(
            "# IKCFG_ST not found in kernel Image\n", encoding="utf-8"
        )
    ikconfig_map = parse_ikconfig_map(ikconfig_text)

    elf_info = run_vmlinux_to_elf(kernel_path, args.output_dir)
    kallsyms_path = args.output_dir / "kallsyms.txt"
    if not kallsyms_path.exists():
        kallsyms_path.write_text("", encoding="utf-8")

    symbols = parse_watch_symbols(kallsyms_path)
    strings_hits = extract_interesting_strings(
        kernel_image, args.output_dir / "strings_highlights.txt"
    )

    generate_c_header(
        args.output_dir / "kernel_info.h",
        args.model,
        args.csc,
        args.firmware,
        boot_info,
        kernel_meta,
        arm64_hdr,
        symbols,
    )

    generate_markdown_report(
        args.output_dir / "report.md",
        args.model,
        args.csc,
        args.firmware,
        boot_info,
        compression,
        arm64_hdr,
        kernel_meta,
        ikconfig_map,
        elf_info,
        symbols,
    )

    summary = {
        "device": {
            "model": args.model,
            "csc": args.csc,
            "firmware": args.firmware,
        },
        "boot_image": boot_info,
        "compression": compression,
        "arm64_header": arm64_hdr,
        "kernel": kernel_meta,
        "ikconfig_count": len(ikconfig_map),
        "security_audit": {
            k: ikconfig_map.get(k, "absent") for k, _ in SECURITY_CONFIGS
        },
        "vmlinux_to_elf": {
            "elf_created": elf_info["elf_created"],
            "total_symbols": elf_info["total_symbols"],
        },
        "watch_symbols": symbols,
        "strings_highlights_count": len(strings_hits),
    }
    (args.output_dir / "summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(f"[*] Analysis complete! Report written to {args.output_dir / 'report.md'}")


if __name__ == "__main__":
    main()
