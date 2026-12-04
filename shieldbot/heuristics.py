from __future__ import annotations

import math
from collections import Counter
import re
import struct
import zipfile
import io
from dataclasses import dataclass, field

MALICIOUS = 80
SUSPICIOUS = 45

_EXECUTABLE_EXT = {".exe", ".scr", ".com", ".pif", ".cpl", ".dll", ".sys", ".msi", ".bat", ".cmd",
                   ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".jar",
                   ".elf", ".bin", ".run", ".sh", ".appimage", ".apk", ".iso", ".img"}
_DOCUMENT_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg",
                 ".jpeg", ".png", ".gif", ".bmp", ".webp", ".mp3", ".mp4", ".mov", ".avi", ".mkv",
                 ".csv", ".odt", ".heic", ".zip", ".rar", ".7z"}
_PACKER_SECTIONS = {b"UPX0", b"UPX1", b"UPX2", b".aspack", b".adata", b".nsp0", b".nsp1", b"MPRESS1",
                    b"MPRESS2", b".petite", b".themida", b".vmp0", b".vmp1", b".enigma1", b"PEC2TO"}

_IMPORT_GROUPS = {
    "process_injection": ({b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread",
                           b"NtUnmapViewOfSection", b"QueueUserAPC", b"SetThreadContext"}, 3, 34),
    "keylogging": ({b"SetWindowsHookExA", b"SetWindowsHookExW", b"GetAsyncKeyState",
                    b"GetKeyboardState", b"GetForegroundWindow"}, 3, 22),
    "file_encryption": ({b"CryptEncrypt", b"BCryptEncrypt", b"CryptGenKey", b"CryptImportKey",
                         b"FindFirstFileW", b"FindNextFileW", b"MoveFileExW"}, 5, 22),
    "shadow_copy_tampering": ({b"vssadmin", b"Win32_ShadowCopy", b"wbadmin", b"bcdedit"}, 1, 30),
    "anti_analysis": ({b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent", b"NtQueryInformationProcess",
                       b"OutputDebugStringA"}, 3, 10),
}

_SCRIPT_RULES = [
    ("powershell_encoded_command", re.compile(rb"(?i)powershell[^\n]{0,80}\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{80,}"), 55),
    ("download_and_execute", re.compile(rb"(?i)(iex|invoke-expression)[\s(]+[^\n]{0,60}(downloadstring|downloaddata|invoke-webrequest|iwr\s)"), 60),
    ("download_and_execute", re.compile(rb"(?i)(downloadstring|downloadfile)\([^\n]{0,200}(iex|invoke-expression|start-process)"), 55),
    ("amsi_bypass", re.compile(rb"(?i)(amsiutils|amsiinitfailed|amsiscanbuffer)"), 60),
    ("base64_execution", re.compile(rb"(?i)frombase64string\([^\n]{0,400}(invoke-expression|iex|\.invoke\()"), 45),
    ("defender_tampering", re.compile(rb"(?i)set-mppreference[^\n]{0,80}-disable(realtimemonitoring|behaviormonitoring|ioavprotection)"), 60),
    ("shadow_copy_deletion", re.compile(rb"(?i)(vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog)"), 70),
    ("boot_recovery_disabled", re.compile(rb"(?i)bcdedit[^\n]{0,40}recoveryenabled\s+no"), 55),
    ("pipe_to_shell", re.compile(rb"(?i)(curl|wget)\s[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b"), 25),
    ("reverse_shell", re.compile(rb"(/dev/tcp/\d{1,3}(\.\d{1,3}){3}/\d+|nc(at)?\s+-e\s+/bin/(ba)?sh|socket\.socket\([^\n]{0,200}subprocess[^\n]{0,80}/bin/(ba)?sh)"), 70),
    ("preload_persistence", re.compile(rb"/etc/ld\.so\.preload"), 40),
    ("cryptominer", re.compile(rb"(?i)(stratum\+tcp://|stratum\+ssl://|xmrig|--donate-level|cryptonight)"), 50),
    ("wscript_shell", re.compile(rb"(?i)(wscript\.shell|shell\.application)[^\n]{0,200}(\.run|\.exec|shellexecute)"), 35),
    ("activex_download", re.compile(rb"(?i)(msxml2\.xmlhttp|winhttp\.winhttprequest)[^\n]{0,600}(adodb\.stream|savetofile)"), 55),
    ("ransom_note", re.compile(rb"(?i)(all\s+(of\s+)?your\s+(important\s+)?files\s+(have\s+been|are)\s+encrypted|to\s+decrypt\s+your\s+files[^\n]{0,200}(bitcoin|btc|monero|\.onion))"), 45),
    ("credential_theft", re.compile(rb"(?i)(login\s+data|cookies|local\s+state)[^\n]{0,120}(chrome|edge|brave)[^\n]{0,200}(cryptunprotectdata|os_crypt|encrypted_key)"), 55),
    ("lolbin_abuse", re.compile(rb"(?i)(certutil(\.exe)?\s+[^\n]{0,40}-urlcache[^\n]{0,40}-f|mshta(\.exe)?\s+(https?|javascript|vbscript):|regsvr32[^\n]{0,40}/i:https?|rundll32[^\n]{0,60}javascript:)"), 55),
]

_ANCHORS = {
    "powershell_encoded_command": (b'powershell',),
    "download_and_execute": (b'download', b'invoke-webrequest', b'iwr '),
    "amsi_bypass": (b'amsi',),
    "base64_execution": (b'frombase64string',),
    "defender_tampering": (b'set-mppreference',),
    "shadow_copy_deletion": (b'shadow', b'wbadmin'),
    "boot_recovery_disabled": (b'bcdedit',),
    "pipe_to_shell": (b'curl', b'wget'),
    "reverse_shell": (b'/dev/tcp/', b'/bin/sh', b'/bin/bash'),
    "preload_persistence": (b'ld.so.preload',),
    "cryptominer": (b'stratum', b'xmrig', b'donate-level', b'cryptonight'),
    "wscript_shell": (b'wscript.shell', b'shell.application'),
    "activex_download": (b'msxml2', b'winhttp'),
    "ransom_note": (b'encrypted', b'decrypt'),
    "credential_theft": (b'login data', b'cookies', b'local state'),
    "lolbin_abuse": (b'certutil', b'mshta', b'regsvr32', b'rundll32'),
}

_MACRO_TRIGGERS = re.compile(rb"(?i)(autoopen|auto_open|document_open|workbook_open|autoexec|document_close)")
_MACRO_ACTIONS = re.compile(rb"(?i)(shell\s*\(|wscript\.shell|createobject|urldownloadtofile|powershell|cmd\.exe|environ\()")


@dataclass
class Analysis:
    score: int = 0
    indicators: list = field(default_factory=list)
    kind: str = "other"

    def add(self, name, weight, detail=None):
        self.score += weight
        entry = {"indicator": name, "weight": weight}
        if detail:
            entry["detail"] = detail
        self.indicators.append(entry)

    @property
    def verdict(self):
        if self.score >= MALICIOUS:
            return "malicious"
        if self.score >= SUSPICIOUS:
            return "suspicious"
        return "clean"


def entropy(data):
    if not data:
        return 0.0
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in Counter(data).values())


def fast_entropy(data, sample=65536):
    if len(data) <= sample:
        return entropy(data)
    step = len(data) // 4
    return sum(entropy(data[i * step:i * step + sample // 4]) for i in range(4)) / 4


def detect_kind(data):
    if data.startswith(b"MZ") and len(data) >= 64:
        offset = int.from_bytes(data[60:64], "little")
        if offset < len(data) - 4 and data[offset:offset + 4] == b"PE\0\0":
            return "pe"
        return "mz"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if data.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk"
    if data.startswith(b"%PDF"):
        return "pdf"
    if data.startswith(b"#!"):
        return "script"
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return "macho"
    return "other"


def _suffixes(name):
    base = re.split(r"[\\/]", name)[-1].lower()
    parts = base.split(".")
    return ["." + part for part in parts[1:]] if len(parts) > 1 else []


def _name_checks(name, kind, result):
    base = re.split(r"[\\/]", name)[-1]
    if "‮" in base:
        result.add("right_to_left_override_name", 60)
    suffixes = _suffixes(name)
    if len(suffixes) >= 2 and suffixes[-1] in _EXECUTABLE_EXT and suffixes[-2] in _DOCUMENT_EXT:
        result.add("double_extension", 45, "".join(suffixes[-2:]))
    if re.search(r"\s{6,}\.\w{2,4}$", base):
        result.add("padded_extension", 35)
    if suffixes and suffixes[-1] in _DOCUMENT_EXT - {".zip", ".rar", ".7z"} and kind in ("pe", "mz", "elf", "macho"):
        result.add("executable_disguised_as_document", 70, suffixes[-1])


def _pe_sections(data):
    offset = int.from_bytes(data[60:64], "little")
    machine, count, _, _, _, optional_size, characteristics = struct.unpack_from("<HHIIIHH", data, offset + 4)
    optional = offset + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    pe32plus = magic == 0x20B
    entry = struct.unpack_from("<I", data, optional + 16)[0]
    directories = optional + (112 if pe32plus else 96)
    dir_count = struct.unpack_from("<I", data, directories - 4)[0]
    table = optional + optional_size
    sections = []
    for index in range(min(count, 96)):
        start = table + index * 40
        if start + 40 > len(data):
            break
        name, vsize, vaddr, rsize, raw, _, _, _, _, flags = struct.unpack_from("<8sIIIIIIHHI", data, start)
        sections.append(dict(name=name.rstrip(b"\0"), vsize=vsize, vaddr=vaddr, rsize=rsize, raw=raw, flags=flags))
    dirs = []
    for index in range(min(dir_count, 16)):
        position = directories + index * 8
        if position + 8 > len(data):
            break
        dirs.append(struct.unpack_from("<II", data, position))
    return dict(machine=machine, characteristics=characteristics, entry=entry, sections=sections,
                directories=dirs, pe32plus=pe32plus)


def _rva_to_offset(rva, sections):
    for section in sections:
        size = max(section["vsize"], section["rsize"])
        if section["vaddr"] <= rva < section["vaddr"] + size:
            return rva - section["vaddr"] + section["raw"]
    return None


def _pe_imports(data, info):
    names = set()
    if len(info["directories"]) < 2:
        return names
    rva, size = info["directories"][1]
    start = _rva_to_offset(rva, info["sections"]) if rva else None
    if start is None:
        return names
    for index in range(256):
        position = start + index * 20
        if position + 20 > len(data):
            break
        lookup, _, _, name_rva, thunk = struct.unpack_from("<IIIII", data, position)
        if not (lookup or name_rva or thunk):
            break
        table = _rva_to_offset(lookup or thunk, info["sections"])
        if table is None:
            continue
        width = 8 if info["pe32plus"] else 4
        flag = 1 << (63 if info["pe32plus"] else 31)
        for item in range(2048):
            entry_pos = table + item * width
            if entry_pos + width > len(data):
                break
            value = int.from_bytes(data[entry_pos:entry_pos + width], "little")
            if not value:
                break
            if value & flag:
                continue
            hint = _rva_to_offset(value & 0x7FFFFFFF, info["sections"])
            if hint is None or hint + 2 >= len(data):
                continue
            end = data.find(b"\0", hint + 2, hint + 258)
            if end > 0:
                names.add(data[hint + 2:end])
            if len(names) > 4096:
                return names
    return names


def _pe_checks(data, result):
    try:
        info = _pe_sections(data)
    except (struct.error, IndexError):
        result.add("malformed_pe_header", 30)
        return
    sections = info["sections"]
    if not sections:
        result.add("pe_without_sections", 30)
        return
    packers = sorted({s["name"].decode("latin-1") for s in sections if s["name"] in _PACKER_SECTIONS})
    if packers:
        result.add("packer_sections", 25, ",".join(packers))
    entry_section = next((s for s in sections if s["vaddr"] <= info["entry"] < s["vaddr"] + max(s["vsize"], s["rsize"])), None)
    if info["entry"] and entry_section is None:
        result.add("entry_point_outside_sections", 30)
    elif entry_section is not None and not entry_section["flags"] & 0x20000000:
        result.add("entry_point_in_non_executable_section", 30)
    writable_exec = [s for s in sections if s["flags"] & 0x20000000 and s["flags"] & 0x80000000]
    if writable_exec:
        result.add("writable_executable_section", 15)
    dense = []
    for section in sections:
        chunk = data[section["raw"]:section["raw"] + min(section["rsize"], 4 * 1024 * 1024)]
        if len(chunk) >= 4096 and fast_entropy(chunk) > 7.3:
            dense.append(section["name"].decode("latin-1", "replace"))
    if dense and len(dense) == len([s for s in sections if s["rsize"] >= 4096]):
        result.add("all_sections_high_entropy", 30, ",".join(dense))
    elif dense:
        result.add("high_entropy_section", 10, ",".join(dense))
    imports = _pe_imports(data, info)
    if len(info["directories"]) > 1 and info["directories"][1][0] and len(imports) <= 4:
        result.add("minimal_import_table", 15, str(len(imports)))
    haystack = imports | {token for token in re.findall(rb"[A-Za-z0-9_.]{5,40}", data[:8 * 1024 * 1024])
                          if token.lower() in {b"vssadmin", b"wbadmin", b"bcdedit", b"win32_shadowcopy"}}
    lowered = {item.lower() for item in haystack}
    for name, (apis, minimum, weight) in _IMPORT_GROUPS.items():
        hits = sorted(api.decode() for api in apis if api in haystack or api.lower() in lowered)
        if len(hits) >= minimum:
            result.add(name, weight, ",".join(hits))
    security = info["directories"][4] if len(info["directories"]) > 4 else (0, 0)
    if not security[0] and result.score:
        result.add("unsigned", 5)
    if len(info["directories"]) > 9 and info["directories"][9][0]:
        result.add("tls_callbacks", 5)


def _elf_checks(data, result):
    if b"UPX!" in data[:4096] or b"UPX!" in data[-4096:]:
        result.add("upx_packed_elf", 25)
    if len(data) > 16384 and fast_entropy(data) > 7.4:
        result.add("high_entropy_elf", 25)


def _macro_checks(name, data, kind, result):
    if kind == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                names = archive.namelist()[:4096]
                vba = [n for n in names if n.lower().endswith("vbaproject.bin")]
                if vba:
                    info = archive.getinfo(vba[0])
                    if info.file_size <= 16 * 1024 * 1024:
                        _inspect_vba(archive.read(vba[0]), result)
                if any(n.lower().endswith(("externallinks/externallink1.xml.rels",)) for n in names):
                    result.add("external_link", 5)
                if "AndroidManifest.xml" in names and "classes.dex" in names:
                    result.kind = "apk"
        except (zipfile.BadZipFile, RuntimeError, ValueError, OSError, EOFError, NotImplementedError):
            pass
    elif kind == "ole":
        if b"V\x00B\x00A" in data or b"_VBA_PROJECT" in data or b"VBA" in data[:1 << 20]:
            _inspect_vba(data, result)


def _inspect_vba(blob, result):
    triggers = _MACRO_TRIGGERS.search(blob)
    actions = _MACRO_ACTIONS.findall(blob)
    if triggers and actions:
        result.add("auto_executing_macro", 70, triggers.group(0).decode("latin-1"))
    elif triggers or actions:
        result.add("macro_present", 15)


def _lnk_checks(data, result):
    text = data.replace(b"\x00", b"").lower()
    if any(token in text for token in (b"powershell", b"cmd.exe /c", b"mshta", b"wscript", b"cscript", b"rundll32", b"certutil")):
        result.add("shortcut_launches_interpreter", 50)
        if b"http" in text or b"-enc" in text or b"frombase64" in text:
            result.add("shortcut_downloads_or_decodes", 30)


_PDF_NAME = re.compile(rb"/[A-Za-z0-9#]{2,40}")
_PDF_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_EMBEDDED_PROGRAM = re.compile(
    rb"(?i)/(?:UF|F)\s*\([^)]{0,200}\.(?:exe|scr|com|bat|cmd|js|jse|vbs|vbe|hta|ps1|msi|lnk|apk|jar|dll)\)")


def _pdf_names(head):
    names = set()
    hidden = False
    for match in _PDF_NAME.finditer(head):
        token = match.group()
        if b"#" in token:
            decoded = _PDF_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), token)
            if decoded != token and decoded[1:] in (b"JavaScript", b"JS", b"Launch", b"OpenAction", b"AA", b"EmbeddedFile"):
                hidden = True
            token = decoded
        names.add(token[1:])
    return names, hidden


def _pdf_checks(data, result):
    head = data[:4 * 1024 * 1024]
    names, hidden = _pdf_names(head)
    script = b"JavaScript" in names or b"JS" in names
    if b"Launch" in names:
        result.add("pdf_launch_action", 45)
    if _PDF_EMBEDDED_PROGRAM.search(head):
        result.add("pdf_embedded_program", 45)
    if hidden:
        result.add("pdf_obfuscated_names", 35)
    if script and (b"OpenAction" in names or b"AA" in names):
        result.add("pdf_auto_javascript", 25)
    elif script:
        result.add("pdf_javascript", 10)


_PRINTABLE = bytes(range(32, 127)) + b"\t\n\r"
_SCRIPT_ONLY = {"preload_persistence", "pipe_to_shell"}


def _script_checks(data, result, binary=False):
    sample = data[:2 * 1024 * 1024]
    seen = set(_SCRIPT_ONLY) if binary else set()
    lowered = sample.lower()
    for name, pattern, weight in _SCRIPT_RULES:
        if name in seen or not any(anchor in lowered for anchor in _ANCHORS[name]):
            continue
        if pattern.search(sample):
            seen.add(name)
            result.add(name, weight)
    if binary:
        return
    window = sample[:65536]
    if window and len(window.translate(None, _PRINTABLE)) / len(window) < 0.05:
        longest = max((len(m) for m in re.findall(rb"[A-Za-z0-9+/=]{400,}", sample[:1 << 20])), default=0)
        if longest > 4000:
            result.add("large_encoded_blob", 15, str(longest))
        if sample.count(b"^") > 200 and b"cmd" in sample.lower():
            result.add("caret_obfuscation", 30)
        if len(re.findall(rb"(?i)chr\(\d+\)", sample)) > 80:
            result.add("char_code_obfuscation", 25)


def analyze(name, data):
    result = Analysis(kind=detect_kind(data))
    if not data:
        return result
    _name_checks(name, result.kind, result)
    if result.kind == "pe":
        _pe_checks(data, result)
        _script_checks(data, result, binary=True)
    elif result.kind == "elf":
        _elf_checks(data, result)
        _script_checks(data, result, binary=True)
    elif result.kind in ("zip", "ole"):
        _macro_checks(name, data, result.kind, result)
    elif result.kind == "lnk":
        _lnk_checks(data, result)
    elif result.kind == "pdf":
        _pdf_checks(data, result)
    else:
        _script_checks(data, result)
    return result
