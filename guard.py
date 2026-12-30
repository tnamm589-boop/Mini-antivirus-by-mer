"""Mini Antivirus bản nâng cao (Windows).
Cài:  pip install psutil watchdog pefile capstone
Chạy: python guard.py   (cùng thư mục với mini_antivirus.py và protection.py)
"""
import base64, codecs, ctypes, json, os, re, subprocess, sys, threading, time, unicodedata, zlib
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import psutil
import mini_antivirus as av
import protection
import capa_scan

REPORTS = os.path.join(av.BASE, "reports")
CACHE_FILE = os.path.join(av.BASE, "cache.json")
STARTUP = os.path.join(os.getenv("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")
PATH_RX = r'[A-Za-z]:\\[^"*?<>|]+?\.(?:exe|dll|bat|cmd|ps1|vbs|js|hta|wsf)\b'
HIDDEN = r"-w[a-z]*\s+h(idden)?\b|-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}|frombase64string"
POWER = "Khởi động lại / tắt máy / đăng xuất"
ACTIONS = [  # (mô tả, regex, có tính phá hoại)
    (POWER, r"\bshutdown(\.exe)?\b[^\n]*\s[/-][rslg]\b|restart-computer|stop-computer|\blogoff\b|exitwindowsex|win32shutdown", False),
    ("Xóa hàng loạt file", r"\b(del|erase)\b[^\n]*\s/s\b|\b(rd|rmdir)\b[^\n]*\s/s\b|remove-item[^\n]*-recurse|deletefolder|rmtree", True),
    ("Format hoặc xóa phân vùng", r"\bformat(\.com)?\s+[a-z]:|diskpart|clear-disk|physicaldrive", True),
    ("Sửa cấu hình khởi động", r"\b(bcdedit|bootrec|bootsect)\b", True),
    ("Xóa bản sao lưu", r"vssadmin[^\n]*delete|shadowcopy\s+delete|wbadmin[^\n]*delete", True),
    ("Khóa công cụ hệ thống hoặc đổi shell", r"disabletaskmgr|disableregistrytools|winlogon[^\n]*(shell|userinit)", True),
    ("Tắt Defender hoặc tường lửa", r"disablerealtimemonitoring|add-mppreference|advfirewall[^\n]*state\s+off", True),
    ("Thêm tài khoản", r"\bnet1?\s+(user|localgroup)\b[^\n]*/add", True),
    ("Sửa registry", r"\breg(\.exe)?\s+(add|delete|import)\b|regwrite|set-itemproperty", False),
    ("Tự cài để chạy lại", r"schtasks[^\n]*/create|currentversion\\run|programs\\startup|\bsc(\.exe)?\s+create", False),
    ("Kết nối/tải từ mạng", r"downloadstring|downloadfile|invoke-webrequest|urlcache|bitsadmin|https?://", False),
]
CAPS = {"Ghi phím": ("SetWindowsHookEx", "GetAsyncKeyState"), "Tiêm mã": ("WriteProcessMemory", "CreateRemoteThread"),
        "Chụp màn hình": ("BitBlt",), "Mạng": ("InternetOpen", "WinHttpOpen", "URLDownload", "WSAStartup"),
        "Tắt/khởi động lại máy": ("ExitWindowsEx", "InitiateSystemShutdown", "InitiateShutdown"),
        "Sửa registry": ("RegSetValue",), "Mã hóa dữ liệu": ("CryptEncrypt", "BCryptEncrypt"),
        "Chống gỡ lỗi": ("CheckRemoteDebuggerPresent", "NtQueryInformationProcess")}
PS_AUDIT = r"""
[Console]::OutputEncoding=[Text.Encoding]::UTF8; $r=@()
Get-ScheduledTask | ? {$_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*'} | % {
  foreach($a in $_.Actions){ $n=$_.TaskPath+$_.TaskName; $r+=@{k="Tác vụ $n"; t=$n; c="$($a.Execute) $($a.Arguments)"} } }
Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -EA 0 | % {
  $c="$($_.CommandLineTemplate) $($_.ExecutablePath) $($_.ScriptText) $($_.ScriptFileName)".Trim()
  if($c){ $r+=@{k="WMI $($_.Name)"; c=$c} } }
Get-CimInstance Win32_Service -Filter "State='Running'" | ? {$_.PathName -match '\\Users\\|\\Temp\\'} | % {
  $r+=@{k="Dịch vụ $($_.Name)"; c=$_.PathName} }
Get-WinEvent -FilterHashtable @{LogName='System';Id=1074} -MaxEvents 3 -EA 0 | % {
  $r+=@{k="Lịch sử restart"; h=1; c="$($_.TimeCreated) $($_.Message)"} }
ConvertTo-Json @($r) -Compress
"""

# ---------- Tối ưu: lấy mẫu entropy, không quét lại file chưa đổi ----------
_entropy, _scan = av.entropy, av.scan_file
av.entropy = lambda d: _entropy(d[::len(d) // 262144 + 1])
try:
    with open(CACHE_FILE, encoding="utf-8") as f:
        saved = json.load(f)
    CACHE = saved["c"] if saved["n"] == len(av.HASHES) else {}
except (OSError, ValueError, KeyError):
    CACHE = {}

def fast_scan(path):
    st = os.stat(path)
    if st.st_size > 300 << 20:
        return 0, []
    key = f"{path}|{st.st_mtime_ns}|{st.st_size}|{downloaded(path)}"
    hit = CACHE.get(key)
    if hit is None:
        if len(CACHE) > 5000:
            CACHE.clear()
        if len(CACHE) > 5000:  # không cho bộ đệm phình mãi
            CACHE.clear()
        hit = CACHE[key] = deep_scan(path)
    return hit[0], hit[1]

av.scan_file = fast_scan

# ---------- Phân tích tĩnh (không chạy file) ----------
def sh(args):
    return subprocess.run(args, capture_output=True, timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)

def read_text(path, limit=1 << 20):
    with open(path, "rb") as f:
        data = f.read(limit)
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "ignore")
    try:  # final=False khi file bị cắt ở limit, để không coi nhầm là sai mã hóa
        return codecs.getincrementaldecoder("utf-8-sig")().decode(data, len(data) < limit)
    except UnicodeDecodeError:  # file ANSI cũ: dùng bảng mã của Windows (CP1258, CP1252...)
        return unicodedata.normalize("NFC", data.decode("mbcs", "replace"))

def decode_blobs(text):
    out = []
    found = [(b, False) for b in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text)[:30]]
    found += [(b, True) for b in re.findall(r"\b(?:[0-9a-fA-F]{2}){16,}\b", text)[:10]]
    for blob, is_hex in found:
        try:
            raw = bytes.fromhex(blob) if is_hex else base64.b64decode(blob + "=" * (-len(blob) % 4))
        except ValueError:
            continue
        candidates = [raw]
        for wbits in (31, -15):  # gzip/deflate, giới hạn 1 MB để tránh bom nén
            try:
                candidates.append(zlib.decompressobj(wbits).decompress(raw, 1 << 20))
            except zlib.error:
                pass
        for data in candidates:
            try:
                s = data.decode("utf-16le" if data[1:2] == b"\0" else "utf-8")
            except ValueError:
                continue
            if len(s) > 3 and sum(c.isprintable() or c in "\r\n\t" for c in s) > len(s) * 0.9:
                out.append(s)
    return out

def char(n):
    return chr(int(n)) if int(n) < 0x110000 else "?"

def deobfuscate(text):
    """Gỡ các lớp làm rối phổ biến mà không chạy mã. Trả về (mã đã gỡ, đoạn giải mã được)."""
    decoded = []
    for _ in range(3):
        before = text
        text = re.sub(r"[`^](?=[A-Za-z])", "", text)
        text = re.sub(r"\[char\]\s*(\d+)", lambda m: f"'{char(m[1])}'", text, flags=re.I)
        text = re.sub(r"\bchrw?\((\d+)\)", lambda m: f'"{char(m[1])}"', text, flags=re.I)
        text = re.sub(r"fromCharCode\(([\d\s,]+)\)",
                      lambda m: '"' + "".join(char(n) for n in re.findall(r"\d+", m[1])) + '"', text)
        text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), text)
        text = re.sub(r"([\"'])\s*[+&]\s*\1", "", text)  # nối chuỗi bị tách
        for s in decode_blobs(text):
            if s not in decoded:
                decoded.append(s)
                text += "\n" + s
        if text == before:
            break
    return text, decoded

def actions(text):
    full, decoded = deobfuscate(text)
    full = full.lower()
    return [(name, bad) for name, rx, bad in ACTIONS if re.search(rx, full)], decoded

# Mẫu dùng \s+ giữa các từ để không tự khớp với chính mã nguồn này
RANSOM = {
    "note": r"(your|all)\s+(\w+\s+){0,3}files?\s+(have\s+been|has\s+been|are|were)\s+(\w+\s+)?encrypted"
            r"|(pay|send)\s+[\d.,]+\s*(btc|bitcoin|xmr|monero)|\b[a-z2-7]{16,56}\.onion\b"
            r"|(dữ\s+liệu|tệp|file)\s+của\s+bạn\s+(đã\s+)?bị\s+mã\s+hóa|tiền\s+chuộc",
    "shadow": r"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete"
              r"|wbadmin\s+delete\s+(catalog|systemstatebackup)|bcdedit\s+[^\n]{0,60}recoveryenabled\s+no",
    "crypto": r"\b(aesmanaged|rijndaelmanaged|aescryptoserviceprovider|rsacryptoserviceprovider|createencryptor"
              r"|cryptencrypt|bcryptencrypt|fernet|chacha20|salsa20)\b|\baes\.new\(|(from|import)\s+(crypto|cryptodome)\b",
    "walk": r"os\.walk\(|\.rglob\(|get-childitem\s+[^\n]{0,80}-recurse|\bfor\s+/r\b"
            r"|findfirstfile[aw]?\s*\(|enumeratefiles\s*\(|\.getfolder\(",
    "rename": r"\.(locked|encrypted|crypted|wncry|locky)\b",
}

RANSOM_SCAN = True  # shield.py bật/tắt theo Cài đặt

def downloaded(path):
    if "\\downloads\\" in path.lower():
        return True
    try:
        with open(path + ":Zone.Identifier", errors="ignore") as f:
            return "ZoneId=3" in f.read()
    except OSError:
        return False

def ransomware_check(path):
    if not path.lower().endswith(av.EXE + av.SCRIPT + (".py", ".pyw")):
        return 0, ""
    with open(path, "rb") as f:
        data = f.read(4 << 20)
    if data[:2] == b"MZ":
        parts = re.findall(rb"[\x20-\x7e]{6,}", data)
        parts += [w.replace(b"\0", b"") for w in re.findall(rb"(?:[\x20-\x7e]\0){6,}", data)]
        text = b"\n".join(parts).decode("ascii", "ignore")
    else:
        text = read_text(path)
    full = (text if data[:2] == b"MZ" else deobfuscate(text)[0]).lower()
    hits = {name for name, rx in RANSOM.items() if re.search(rx, full)}
    if "shadow" in hits:
        return 80, "Ransomware: xóa bản sao lưu"
    if "note" in hits and hits & {"crypto", "rename"}:
        return 90, "Ransomware: mã hóa file kèm thông báo tống tiền"
    if {"crypto", "walk", "rename"} <= hits:
        return 85, "Ransomware: duyệt, mã hóa và đổi đuôi file hàng loạt"
    if {"crypto", "walk"} <= hits or "note" in hits:
        return 45, "Có dấu hiệu mã hóa file hoặc tống tiền"
    return 0, ""

def deep_scan(path):
    score, why = _scan(path)
    if RANSOM_SCAN and score < 100 and downloaded(path):
        extra, reason = ransomware_check(path)
        if extra:
            score, why = min(99, score + extra), why + [reason]
    return score, why

def disassemble(path):
    import capstone, pefile  # chỉ nạp khi cần
    pe = pefile.PE(path, fast_load=True)
    try:
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        apis = [i.name.decode("ascii", "ignore") for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
                for i in d.imports if i.name]
        mode = capstone.CS_MODE_64 if pe.FILE_HEADER.Machine == 0x8664 else capstone.CS_MODE_32
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        code = capstone.Cs(capstone.CS_ARCH_X86, mode).disasm(pe.get_data(ep, 160), pe.OPTIONAL_HEADER.ImageBase + ep)
        asm = [f"{i.address:#x}  {i.mnemonic} {i.op_str}" for i in code]
    finally:
        pe.close()
    return [c for c, keys in CAPS.items() if any(a.startswith(keys) for a in apis)], asm

def report_file(path):
    with open(path, "rb") as f:
        data = f.read(8 << 20)
    score, why = av.scan_file(path)
    out, asm = [f"File: {path}", f"Điểm: {score}/100 {'; '.join(why)}"], []
    if data[:2] == b"MZ":
        parts = re.findall(rb"[\x20-\x7e]{6,}", data)
        parts += [w.replace(b"\0", b"") for w in re.findall(rb"(?:[\x20-\x7e]\0){6,}", data)]
        text = b"\n".join(parts).decode("ascii", "ignore")
        try:
            caps, asm = disassemble(path)
            out.append("Khả năng theo API import: " + (", ".join(caps) or "không thấy gì đặc biệt"))
        except Exception:
            out.append("Cấu trúc PE lỗi hoặc bị làm rối")
    else:
        text = read_text(path)
    found, decoded = actions(text)
    out += ["", "Thay đổi/hành vi có thể gây ra:"]
    out += [("  [NGUY HIỂM] " if bad else "  - ") + name for name, bad in found] or ["  Không phát hiện"]
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]+|\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))[:30]
    if urls:
        out += ["", "Địa chỉ mạng:"] + urls
    for s in decoded[:5]:
        out += ["", "Chuỗi base64 đã giải mã:", s[:800]]
    if asm:
        out += ["", "Disassembly tại điểm vào:"] + asm
    elif data[:2] != b"MZ":
        out += ["", "Mã nguồn (đã bỏ ký tự làm rối):", text[:4000].replace("`", "").replace("^", "")]
    return "\n".join(out)

def scripts_of(proc):
    args = proc.cmdline()
    names = [a.strip('" ') for a in args[1:]] + re.findall(PATH_RX, " ".join(args), re.I)
    cwd = proc.cwd()
    return [f for f in dict.fromkeys(os.path.join(cwd, n) for n in names)
            if f.lower().endswith(av.SCRIPT) and os.path.isfile(f)]

def clean_reports(days=30):
    try:
        if os.lstat(REPORTS).st_file_attributes & 0x400:  # junction/symlink: không đụng tới
            return
        for e in os.scandir(REPORTS):
            if re.search(r"\.\d{9,}\.txt$", e.name) and time.time() - e.stat().st_mtime > days * 86400:
                os.remove(e.path)
    except OSError:
        pass

def events(channel, query):
    """Nhận sự kiện Windows kiểu đẩy: luồng ngủ cho tới khi có sự kiện mới."""
    k32, wev = ctypes.WinDLL("kernel32"), ctypes.WinDLL("wevtapi")
    H, D, S = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p
    k32.CreateEventW.restype = wev.EvtSubscribe.restype = H
    k32.CreateEventW.argtypes = [H, ctypes.c_int, ctypes.c_int, S]
    k32.ResetEvent.argtypes = wev.EvtClose.argtypes = [H]
    k32.WaitForSingleObject.argtypes = [H, D]
    wev.EvtSubscribe.argtypes = [H, H, S, S, H, H, H, D]
    wev.EvtNext.argtypes = [H, D, ctypes.POINTER(H), D, D, ctypes.POINTER(D)]
    wev.EvtRender.argtypes = [H, H, D, D, H, ctypes.POINTER(D), ctypes.POINTER(D)]
    signal = k32.CreateEventW(None, True, False, None)
    sub = wev.EvtSubscribe(None, signal, channel, query, None, None, None, 1)  # 1: chỉ sự kiện mới
    if not sub:
        k32.CloseHandle.argtypes = [H]
        k32.CloseHandle(signal)
        return
    buf, item = ctypes.create_unicode_buffer(32768), H()
    used, props, got = D(), D(), D()
    while k32.WaitForSingleObject(signal, 0xFFFFFFFF) == 0:
        k32.ResetEvent(signal)
        while wev.EvtNext(sub, 1, ctypes.byref(item), 0, 0, ctypes.byref(got)):
            if wev.EvtRender(None, item, 1, ctypes.sizeof(buf), buf, ctypes.byref(used), ctypes.byref(props)):
                yield buf.value
            wev.EvtClose(item)

def elevate():
    shell = ctypes.windll.shell32
    if shell.IsUserAnAdmin() or not messagebox.askyesno(
            "Quyền quản trị", "Cho phép chạy với quyền Administrator để bảo vệ đầy đủ hơn?"):
        return False
    # bản exe: sys.executable chính là app, không truyền đường dẫn file
    params = "" if getattr(sys, "frozen", False) else subprocess.list2cmdline([os.path.abspath(sys.argv[0])])
    return shell.ShellExecuteW(None, "runas", sys.executable, params, None, 1) > 32

class GuardApp(protection.ProtectedApp):
    def __init__(self, root):
        self.reported, self.seen, self.approved = set(), set(), 0
        super().__init__(root)
        bar = ttk.Frame(root, padding=(8, 0, 8, 4))
        bar.pack(fill="x", before=self.tree)
        ttk.Button(bar, text="Phân tích (dịch ngược) file...", command=self.analyze).pack(side="left")
        ttk.Button(bar, text="Kiểm tra mã ngầm ngay", command=self.audit_now).pack(side="left", padx=4)
        ttk.Button(bar, text="Giải obf file...", command=self.show_deobf).pack(side="left")
        root.protocol("WM_DELETE_WINDOW", self.close)
        for job in (self.audit_loop, self.power_watch):
            threading.Thread(target=job, daemon=True).start()

    def save_cache(self):
        try:
            with open(CACHE_FILE, "w", encoding="utf-8") as f:
                json.dump({"n": len(av.HASHES), "c": dict(CACHE)}, f)
        except (OSError, RuntimeError):
            pass

    def close(self):
        self.save_cache()
        self.root.destroy()

    def block_file(self):
        CACHE.clear()
        super().block_file()

    # ---------- tự động dịch ngược ----------
    def save_report(self, path):
        if not path or path in self.reported or not os.path.isfile(path):
            return
        self.reported.add(path)
        try:
            os.makedirs(REPORTS, exist_ok=True)
            out = os.path.join(REPORTS, f"{os.path.basename(path)}.{int(time.time())}.txt")
            with open(out, "w", encoding="utf-8") as f:
                f.write(report_file(path))
        except Exception as e:
            print("Không phân tích được", path, e)

    def block_path(self, path, msg):
        if threading.current_thread() is threading.main_thread():  # tránh treo giao diện
            threading.Thread(target=self.block_path, args=(path, msg), daemon=True).start()
            return
        self.save_report(path)  # phân tích trước khi cách ly
        super().block_path(path, msg)

    def log(self, score, path, msg):
        if score >= 40 and not path.lower().startswith(protection.TRUSTED):
            threading.Thread(target=self.save_report, args=(path,), daemon=True).start()
        super().log(score, path, msg)

    def show_file(self, title, make_text):
        path = filedialog.askopenfilename()
        if not path:
            return
        result = []
        self.status.set("Đang phân tích, file lớn có thể mất vài phút...")
        def work():
            try:
                result.append(make_text(os.path.normpath(path)))
            except Exception as e:
                result.append(f"Không phân tích được: {e}")
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        def check():  # chỉ luồng chính đụng vào giao diện
            if thread.is_alive():
                return self.root.after(100, check)
            self.status.set("Phân tích xong")
            win = tk.Toplevel(self.root)
            win.title(title)
            box = tk.Text(win, width=110, height=35, wrap="word")
            box.pack(fill="both", expand=True)
            box.insert("1.0", result[0])
            box["state"] = "disabled"
        check()

    def analyze(self):
        self.show_file("Phân tích tĩnh", lambda p: f"{report_file(p)}\n\n{capa_scan.report(p)}")

    def show_deobf(self):
        self.show_file("Mã sau khi giải obf", lambda p: deobfuscate(read_text(p))[0][:200000])

    # ---------- chặn restart / đăng xuất ----------
    def check_process(self, pid):
        try:
            p = psutil.Process(pid)
            if os.getpid() in [x.pid for x in p.parents()]:
                return  # lệnh do chính antivirus chạy
            name, args = p.name().lower(), p.cmdline()
            sources = scripts_of(p) if name in protection.SHELLS else []
        except (psutil.Error, OSError):
            return
        cmd = " ".join(args).lower()
        try:
            text = "\n".join([cmd] + [read_text(f) for f in sources]).lower()
        except OSError:
            text = cmd
        power = name in ("shutdown.exe", "logoff.exe") or (
            name in protection.SHELLS | {"wmic.exe", "rundll32.exe"} and re.search(ACTIONS[0][1], text))
        if power and not {"/a", "-a"} & set(cmd.split()):
            return self.guard_power(p, args, sources)
        super().check_process(pid)

    def guard_power(self, p, args, sources):
        victims, cwd = [p], None
        try:
            cwd = p.cwd()
            for parent in p.parents():
                if parent.name().lower() in protection.CRITICAL:
                    break
                found = scripts_of(parent)
                if found:
                    sources, victims = sources + found, victims + [parent]
        except (psutil.Error, OSError):
            pass
        for proc in victims:
            try:
                protection.kill_tree(proc)
            except psutil.Error:
                pass
        aborted = sh(["shutdown", "/a"]).returncode == 0
        cmd = subprocess.list2cmdline(args)
        try:
            found = actions("\n".join([cmd] + [read_text(f) for f in sources]))[0]
        except OSError:
            found = actions(cmd)[0]
        msg = ("Phát hiện lệnh khởi động lại/tắt/đăng xuất\nNguồn: " + (", ".join(sources) or cmd) + "\n"
               + "\n".join("• " + n for n, _ in found)
               + ("\nĐã hủy lệnh." if aborted else "\nĐã tắt tiến trình gọi lệnh."))
        if any(bad for _, bad in found):
            self.log(90, "", msg)
            self.asks.put((msg + "\n\nCó hành vi phá hoại nên không cho chạy.", None, None))
            for f in sources:
                self.block_path(f, "Script restart kèm hành vi phá hoại")
        else:
            self.log(60, "", msg)
            self.asks.put((msg + "\n\nCho phép chạy lệnh này?",
                           lambda: self.allow_power(args, cwd, sources), None))

    def allow_power(self, args, cwd, sources):
        self.approved = time.time() + 120
        if sources and sources[0].lower().endswith((".bat", ".cmd", ".vbs")):
            os.startfile(sources[0])
        elif args:
            subprocess.Popen(args, cwd=cwd, creationflags=subprocess.CREATE_NEW_CONSOLE)

    def power_watch(self):  # bắt yêu cầu restart gọi thẳng API (Event 1074)
        for xml in events("System", "*[System[EventID=1074]]"):
            m = re.search(r"param1.>(.*?) \(", xml)
            if not (m and time.time() > self.approved and self.enabled("behavior")):
                continue
            exe = m.group(1)
            risky = "shutdown.exe" in exe.lower() or not exe.lower().startswith(protection.TRUSTED)
            try:
                if risky and sh(["shutdown", "/a"]).returncode == 0:
                    self.log(80, exe, "Đã hủy yêu cầu tắt/khởi động lại máy")
                    self.asks.put((f"Đã hủy yêu cầu restart/tắt máy từ:\n{exe}", None, None))
            except (OSError, subprocess.SubprocessError):
                pass
        self.log(0, "", "Không đăng ký được sự kiện restart (Event 1074)")

    # ---------- kiểm tra mã ngầm định kỳ ----------
    def audit_now(self):
        self.seen.clear()
        threading.Thread(target=self.audit, daemon=True).start()

    def audit_loop(self):
        while True:
            try:
                if self.enabled("behavior"):
                    self.audit()
                self.save_cache()
                clean_reports()
            except Exception as e:
                self.log(0, "", f"Lỗi kiểm tra định kỳ: {e}")
            time.sleep(1800)  # PowerShell nặng, 30 phút một lần là đủ

    def audit(self):
        enc = base64.b64encode(PS_AUDIT.encode("utf-16le")).decode()
        try:
            raw = sh(["powershell", "-NoProfile", "-EncodedCommand", enc]).stdout
            items = json.loads(raw.decode("utf-8", "ignore") or "[]")
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            items = []
            self.log(0, "", f"Không đọc được tác vụ/WMI: {e}")
        for p in psutil.process_iter(["name", "cmdline"]):
            line = " ".join(p.info["cmdline"] or [])
            if (p.info["name"] or "").lower() in protection.SHELLS and re.search(HIDDEN, line.lower()):
                items.append({"k": f"Tiến trình ẩn PID {p.pid}", "c": line})
        items += [{"k": "Khởi động " + key[1], "c": val, "run": key} for key, val in protection.autoruns().items()]
        if os.path.isdir(STARTUP):
            items += [{"k": "Startup", "c": os.path.join(STARTUP, f)} for f in os.listdir(STARTUP)]
        for item in items:
            self.inspect_item(item)

    def inspect_item(self, it):
        k, c = it["k"], it["c"] or ""
        if (k, c) in self.seen:
            return
        self.seen.add((k, c))
        if "h" in it:
            return self.log(0, "", f"{k}: " + " ".join(c.split())[:300])
        text, score, why, target = c, 0, [], ""
        for f in re.findall(PATH_RX, os.path.expandvars(c), re.I)[:4]:
            if os.path.isfile(f) and not f.lower().startswith(protection.TRUSTED):
                try:
                    s, w = av.scan_file(f)
                    target, score, why = f, max(score, s), why + w
                    if f.lower().endswith(av.SCRIPT):
                        text += "\n" + read_text(f)
                except OSError:
                    pass
        found = actions(text)[0]
        bad = [n for n, b in found if b]
        power = any(n == POWER for n, _ in found)
        if re.search(HIDDEN, text.lower()):
            score, why = score + 40, why + ["Chạy ẩn hoặc mã hóa"]
        if k.startswith("WMI "):
            score, why = score + 60, why + ["Mã ngầm đăng ký trong WMI"]
        if bad:
            score, why = score + 70, why + bad
        if power:
            score, why = score + 50, why + [POWER]
        if score < 40:
            return
        reasons = "; ".join(why)
        self.log(score, target, f"{k}: {reasons} | {c[:200]}")
        if not (power or bad):
            return
        if "run" in it:
            self.new_autorun(it["run"], c)
        elif "t" in it:
            def disable():
                if sh(["schtasks", "/Change", "/TN", it["t"], "/DISABLE"]).returncode:
                    self.asks.put(("Không tắt được tác vụ (cần quyền Admin).", None, None))
            self.asks.put((f"{k}\n{reasons}\n\nVô hiệu hóa tác vụ này?", disable, None))
        elif target:
            self.asks.put((f"{target}\n{reasons}\n\nCách ly file này?",
                           lambda: self.block_path(target, "Kết quả kiểm tra định kỳ"), None))

if __name__ == "__main__":
    root = tk.Tk()
    root.withdraw()
    if elevate():
        sys.exit()
    me = psutil.Process()
    me.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)  # nhường CPU và ổ đĩa cho máy
    me.ionice(psutil.IOPRIO_LOW)
    root.deiconify()
    GuardApp(root)
    root.mainloop()
