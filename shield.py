"""Chữ ký số, loại trừ, giám sát USB/micro/camera/mạng, khay hệ thống (Windows).
Cài thêm: pip install pystray pillow
"""
import ctypes, ipaddress, json, os, queue, re, subprocess, sys, threading, time, winreg
import tkinter as tk
from ctypes import wintypes
from tkinter import ttk, filedialog, messagebox, simpledialog
import psutil, pystray
from PIL import Image, ImageDraw
import mini_antivirus as av
import protection
import guard
import procscan

WINDIR = os.getenv("SystemRoot", r"C:\Windows")
POWERSHELL = os.path.join(WINDIR, r"System32\WindowsPowerShell\v1.0\powershell.exe")
NETSH = os.path.join(WINDIR, r"System32\netsh.exe")
REG_KEY, REG64 = r"SOFTWARE\MiniAntivirus", winreg.KEY_WOW64_64KEY
CONSENT = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
SIGNABLE = av.EXE + (".msi", ".ps1", ".vbs", ".js", ".cab")
ROOT_RISKY = av.EXE + av.SCRIPT + (".lnk", ".msi")
MINING_PORTS = {3333, 4444, 5555, 7777, 14433, 14444, 45700}
BLACKLIST = os.path.join(av.BASE, "blacklist.txt")
DEFAULT_BLACKLIST = ("# Mỗi dòng một IP, dải CIDR hoặc tên miền\nsupportxmr.com\nnanopool.org\n"
                     "moneroocean.stream\nhashvault.pro\n2miners.com\nc3pool.com\n")
SIGS = {}

# ---------- chữ ký số ----------
PUBLISHERS = {"Microsoft Corporation", "Microsoft Windows", "Google LLC", "Mozilla Corporation", "Valve Corp.",
              "Adobe Inc.", "Apple Inc.", "NVIDIA Corporation", "Intel Corporation"}

class GUID(ctypes.Structure):
    _fields_ = [("a", wintypes.DWORD), ("b", wintypes.WORD), ("c", wintypes.WORD), ("d", ctypes.c_ubyte * 8)]

class FILE_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("path", wintypes.LPCWSTR), ("hFile", wintypes.HANDLE),
                ("subject", ctypes.c_void_p)]

class TRUST_DATA(ctypes.Structure):  # WINTRUST_DATA
    _fields_ = [("cbStruct", wintypes.DWORD), ("policy", ctypes.c_void_p), ("sip", ctypes.c_void_p),
                ("ui", wintypes.DWORD), ("revocation", wintypes.DWORD), ("choice", wintypes.DWORD),
                ("file", ctypes.POINTER(FILE_INFO)), ("action", wintypes.DWORD), ("state", wintypes.HANDLE),
                ("url", ctypes.c_void_p), ("flags", wintypes.DWORD), ("context", wintypes.DWORD),
                ("settings", ctypes.c_void_p)]

class PROV_CERT(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("cert", ctypes.c_void_p)]

class PROV_SIGNER(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("when", wintypes.FILETIME), ("count", wintypes.DWORD),
                ("chain", ctypes.POINTER(PROV_CERT))]

VERIFY_V2 = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
wintrust, crypt32 = ctypes.WinDLL("wintrust"), ctypes.WinDLL("crypt32")
wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(TRUST_DATA)]
wintrust.WinVerifyTrust.restype = ctypes.c_long
wintrust.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
wintrust.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
wintrust.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
wintrust.WTHelperGetProvSignerFromChain.restype = ctypes.POINTER(PROV_SIGNER)
crypt32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                       wintypes.LPWSTR, wintypes.DWORD]

def verify(path):
    info = FILE_INFO(ctypes.sizeof(FILE_INFO), path, None, None)
    data = TRUST_DATA(cbStruct=ctypes.sizeof(TRUST_DATA), ui=2, choice=1, file=ctypes.pointer(info),
                      action=1, flags=0x1000)  # không hiện hộp thoại, không tải qua mạng
    code = wintrust.WinVerifyTrust(-1, ctypes.byref(VERIFY_V2), ctypes.byref(data)) & 0xFFFFFFFF
    name = ""
    try:
        prov = wintrust.WTHelperProvDataFromStateData(data.state)
        signer = wintrust.WTHelperGetProvSignerFromChain(prov, 0, False, 0) if prov else None
        if signer and signer.contents.count:
            buf = ctypes.create_unicode_buffer(256)
            crypt32.CertGetNameStringW(signer.contents.chain[0].cert, 4, 0, None, buf, 256)
            name = buf.value
    finally:
        data.action = 2  # giải phóng trạng thái
        wintrust.WinVerifyTrust(-1, ctypes.byref(VERIFY_V2), ctypes.byref(data))
    status = {0: "Valid", 0x800B0100: "NotSigned", 0x80096010: "HashMismatch"}.get(code, "NotTrusted")
    return status, name

def signature(path):
    try:
        st = os.stat(path)
        key = (path, st.st_mtime_ns, st.st_size)
        if key not in SIGS:
            SIGS[key] = verify(path)
        return SIGS[key]
    except OSError:
        return "Unknown", ""

def from_internet(path):
    try:
        with open(path + ":Zone.Identifier", errors="ignore") as f:
            return bool(re.search(r"ZoneId=[34]", f.read()))
    except OSError:
        return False

# ---------- loại trừ (HKLM: chỉ Admin ghi được) ----------
def load_exclusions():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REG_KEY, 0, winreg.KEY_READ | REG64) as k:
            return set(winreg.QueryValueEx(k, "Exclusions")[0])
    except OSError:
        return set()

def save_exclusions(items):
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, REG_KEY, 0, winreg.KEY_WRITE | REG64) as k:
        winreg.SetValueEx(k, "Exclusions", 0, winreg.REG_MULTI_SZ, sorted(items))

EXCLUDED = load_exclusions()

FEATURES = {"files": "Bảo vệ file", "ransom": "Chống Ransomware", "behavior": "Chặn hành vi",
            "net": "Giám sát Mạng/USB", "auto": "Tự động cách ly"}

def load_settings():
    values = dict.fromkeys(FEATURES, True)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REG_KEY, 0, winreg.KEY_READ | REG64) as k:
            saved = json.loads(winreg.QueryValueEx(k, "Settings")[0])
        values.update({key: bool(saved[key]) for key in FEATURES if key in saved})
    except (OSError, ValueError, TypeError):
        pass
    return values

def save_settings(values):
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, REG_KEY, 0, winreg.KEY_WRITE | REG64) as k:
        winreg.SetValueEx(k, "Settings", 0, winreg.REG_SZ, json.dumps(values))

SETTINGS = load_settings()
guard.RANSOM_SCAN = SETTINGS["ransom"]

def excluded(path):
    p = os.path.normcase(os.path.abspath(path))
    return any(p == e or p.startswith(e + os.sep) for e in EXCLUDED)

def too_broad(p):
    home = os.path.normcase(os.path.expanduser("~"))
    return (len(p) <= 3 or p in (home, os.path.dirname(home)) or p.startswith(os.path.normcase(WINDIR))
            or "\\temp" in p or p.endswith(("\\downloads", "\\appdata", "\\appdata\\local", "\\appdata\\roaming")))

guard.CACHE.clear()  # chỉ tin cache trong RAM, file cache trên đĩa có thể bị mã độc sửa
protection.ALLOW = os.devnull
protection.OWN.update(os.path.normcase(os.path.abspath(f))
                      for f in (__file__, guard.__file__, procscan.__file__))
_fast = av.scan_file

def smart_scan(path):
    if excluded(path):
        return 0, []
    score, why = _fast(path)
    if 40 <= score < 100 and path.lower().endswith(SIGNABLE):  # hash độc (100) không được giảm
        status, signer = signature(path)
        if status == "Valid":
            score = 0 if signer in PUBLISHERS else score - 40
            why = why + [f"Chữ ký hợp lệ của {signer}"]
        elif status == "HashMismatch":
            score, why = score + 40, why + ["Chữ ký hỏng: file đã bị sửa"]
    return max(0, min(score, 100)), why

av.scan_file = smart_scan
protection.CMD_RULES.extend([
    ("Đào tiền ảo", [r"stratum\+(tcp|ssl)://|--donate-level|xmrig"], 80),
    ("Tắt tường lửa/Defender", [r"netsh.*firewall.*(state\s+off|opmode\s+disable)|net1?\s+stop\s+(windefend|mpssvc)"], 70),
    ("Lợi dụng công cụ Windows", [r"rundll32.*javascript:|bitsadmin.*/transfer|certutil.*-decode"], 50),
])

# ---------- micro/camera, Defender, mạng ----------
def devices_in_use():
    found = set()
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for device, label in (("microphone", "micro"), ("webcam", "camera")):
            for sub in ("", r"\NonPackaged"):
                try:
                    with winreg.OpenKey(hive, rf"{CONSENT}\{device}{sub}") as k:
                        for i in range(winreg.QueryInfoKey(k)[0]):
                            name = winreg.EnumKey(k, i)
                            try:
                                with winreg.OpenKey(k, name) as app:
                                    if winreg.QueryValueEx(app, "LastUsedTimeStop")[0] == 0:
                                        found.add((label, name.replace("#", "\\")))
                            except OSError:
                                pass
                except OSError:
                    pass
    return found

def defender_exclusions():
    out = set()
    for kind in ("Paths", "Processes", "Extensions"):
        try:
            key = r"SOFTWARE\Microsoft\Windows Defender\Exclusions" + "\\" + kind
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | REG64) as k:
                out |= {winreg.EnumValue(k, i)[0] for i in range(winreg.QueryInfoKey(k)[1])}
        except OSError:
            pass
    return out

def load_blacklist():
    if not os.path.exists(BLACKLIST):
        with open(BLACKLIST, "w", encoding="utf-8") as f:
            f.write(DEFAULT_BLACKLIST)
    ips, nets, domains = set(), [], set()
    with open(BLACKLIST, encoding="utf-8", errors="ignore") as f:
        for line in f:
            words = line.split("#")[0].split()
            if not words:
                continue
            item = words[-1].lower()  # nhận cả định dạng file hosts
            try:
                net = ipaddress.ip_network(item, strict=False)
                if net.num_addresses == 1:
                    ips.add(str(net.network_address))
                else:
                    nets.append(net)
            except ValueError:
                domains.add(item)
    return ips, nets, domains

def block_ip(ip):
    ipaddress.ip_address(ip)
    for direction in ("out", "in"):
        r = guard.sh([NETSH, "advfirewall", "firewall", "add", "rule", f"name=MiniAV {ip}",
                      f"dir={direction}", "action=block", f"remoteip={ip}"])
        if r.returncode:
            raise OSError("Không thêm được luật tường lửa (cần quyền Admin)")

# ---------- WM_DEVICECHANGE ----------
WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]

def device_listener(on_arrival):
    user32 = ctypes.WinDLL("user32")
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    user32.DefWindowProcW.restype = ctypes.c_ssize_t
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                       ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                       wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]

    def proc(hwnd, msg, wparam, lparam):
        if msg == 0x0219 and wparam == 0x8000:  # WM_DEVICECHANGE, DBT_DEVICEARRIVAL
            on_arrival()
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    callback = WNDPROC(proc)
    wc = WNDCLASSW(lpfnWndProc=callback, hInstance=kernel32.GetModuleHandleW(None), lpszClassName="MiniAVDevice")
    user32.RegisterClassW(ctypes.byref(wc))
    user32.CreateWindowExW(0, "MiniAVDevice", None, 0, 0, 0, 0, 0, None, None, wc.hInstance, None)
    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        user32.DispatchMessageW(ctypes.byref(msg))

def tray_image():
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon([(32, 2), (60, 14), (54, 46), (32, 62), (10, 46), (4, 14)], fill=(30, 136, 80))
    d.line([(20, 32), (29, 41), (45, 23)], fill="white", width=6)
    return img

class ShieldApp(procscan.ProcApp):
    def __init__(self, root, debug_ok):
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW(None, False, "Global\\MiniAntivirus")
        if ctypes.get_last_error() == 183:  # đã có bản đang chạy
            messagebox.showinfo("Mini Antivirus", "Ứng dụng đang chạy ở khay hệ thống.")
            sys.exit()
        self.icon, self.last_toast, self.checked = None, 0, set()
        self.ui, self.device_event, self.excl_lock = queue.Queue(), threading.Event(), threading.Lock()
        super().__init__(root, debug_ok)
        self.allow = {e[7:] for e in EXCLUDED if e.startswith("sha256:")}
        bar = ttk.Frame(root, padding=(8, 0, 8, 4))
        bar.pack(fill="x", before=self.tree)
        for text, cmd in [
                ("Loại trừ file", lambda: self.add_exclusion(filedialog.askopenfilename())),
                ("Loại trừ thư mục", lambda: self.add_exclusion(filedialog.askdirectory())),
                ("Xem/xóa loại trừ", self.show_exclusions),
                ("Chặn IP mục chọn", self.block_selected_ip), ("Bỏ chặn IP", self.unblock_ip), ("Cài đặt bảo mật", self.show_settings)]:
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=2)
        root.geometry("1150x600")
        self.icon = pystray.Icon("MiniAV", tray_image(), "Mini Antivirus", pystray.Menu(
            pystray.MenuItem("Mở", lambda: self.ui.put(self.show), default=True),
            pystray.MenuItem("Thoát", lambda: self.ui.put(self.quit_app))))
        self.icon.run_detached()
        root.protocol("WM_DELETE_WINDOW", self.hide)
        for item in sorted(EXCLUDED):
            self.log(0, item, "Đang nằm trong danh sách loại trừ")
        for item in sorted(defender_exclusions()):
            self.log(0, item, "Windows Defender đang loại trừ mục này")
        if EXCLUDED:
            root.after(2000, lambda: self.toast(f"Có {len(EXCLUDED)} mục loại trừ, hãy kiểm tra."))
        off = [FEATURES[k] for k, on in SETTINGS.items() if not on]
        if off:
            self.log(50, "", "Đang TẮT: " + ", ".join(off))
        for job in (lambda: device_listener(self.device_event.set), self.drive_watch,
                    self.sensor_watch, self.net_watch):
            threading.Thread(target=job, daemon=True).start()
        self.pump()
        self.trim()

    # ---------- khay hệ thống ----------
    def pump(self):
        while not self.ui.empty():
            self.ui.get()()
        self.root.after(200, self.pump)

    def show(self):
        self.root.deiconify()
        self.root.lift()

    def hide(self):
        self.root.withdraw()
        self.toast("Vẫn đang bảo vệ ở khay hệ thống.")

    def quit_app(self):
        self.show()
        if messagebox.askyesno("Thoát", "Thoát sẽ tắt bảo vệ. Bạn chắc chứ?"):
            self.icon.stop()
            self.root.destroy()

    def toast(self, msg):
        if self.icon:
            try:
                self.icon.notify(msg[:250], "Mini Antivirus")
            except Exception:
                pass

    def log(self, score, path, msg):
        super().log(score, path, msg)
        if score >= 40 and time.time() - self.last_toast > 3:
            self.last_toast = time.time()
            self.toast(f"{msg}\n{path}")

    def poll_asks(self):
        if not self.asks.empty():
            text, yes, no = self.asks.get()
            if yes is None and no is None:
                self.toast(text)
            else:
                self.show()
                self.root.bell()
                try:
                    action = yes if messagebox.askyesno("Cảnh báo bảo mật", text) else no
                    if action:
                        action()
                except (OSError, psutil.Error) as e:
                    messagebox.showerror("Không thực hiện được", str(e))
        self.root.after(200, self.poll_asks)

    def trim(self):  # giới hạn số dòng để không tốn RAM
        for iid in self.tree.get_children()[:-500]:
            self.tree.delete(iid)
            self.items.pop(iid, None)
        self.root.after(10000, self.trim)

    def trusted_writer(self, p):
        if super().trusted_writer(p):
            return True
        status, signer = signature(p.exe())
        return (status == "Valid" and signer in ("Microsoft Corporation", "Microsoft Windows")
                and p.name().lower() not in protection.SHELLS)

    def save_cache(self):
        pass

    # ---------- chữ ký file tải về ----------
    def scan(self, path):
        score, why = super().scan(path)
        if score < 100 and path.lower().endswith(SIGNABLE) and from_internet(path) and not excluded(path):
            status, signer = signature(path)
            if status == "NotSigned":
                score, why = score + 20, why + ["Tải từ mạng, không có chữ ký số"]
            if path not in self.checked:
                self.checked.add(path)
                info = f"chữ ký hợp lệ của {signer}" if status == "Valid" else "KHÔNG có chữ ký hợp lệ"
                msg = f"File vừa tải {os.path.basename(path)}: {info}"
                self.log(score, path, msg)
                self.toast(msg)
        return score, why

    # ---------- loại trừ ----------
    def set_exclusions(self, items):
        global EXCLUDED
        try:
            with self.excl_lock:
                save_exclusions(items)
                EXCLUDED = set(items)
        except OSError as e:
            return self.asks.put((f"Không lưu được loại trừ (cần Admin): {e}", None, None))
        self.cache.clear()

    def save_allow(self):  # hash được khôi phục cũng nằm trong HKLM
        self.set_exclusions({e for e in EXCLUDED if not e.startswith("sha256:")}
                            | {"sha256:" + h for h in self.allow})

    def add_exclusion(self, path):
        if not path:
            return
        p = os.path.normcase(os.path.abspath(path))
        if too_broad(p):
            return messagebox.showwarning("Từ chối", "Vùng này quá rộng hoặc nhạy cảm để loại trừ.")
        if messagebox.askyesno("Thêm loại trừ", f"Antivirus sẽ KHÔNG quét:\n{p}\n\nBạn chắc chắn?"):
            self.set_exclusions(EXCLUDED | {p})
            self.log(0, p, "Đã thêm vào danh sách loại trừ")
            self.toast(f"Đã thêm loại trừ: {p}")

    def show_exclusions(self):
        win = tk.Toplevel(self.root)
        win.title("Danh sách loại trừ")
        box = tk.Listbox(win, width=100, selectmode="extended")
        box.pack(fill="both", expand=True, padx=8, pady=8)
        items = sorted(EXCLUDED)
        box.insert("end", *items)
        def remove():
            for i in reversed(box.curselection()):  # duyệt ngược để chỉ số không lệch
                gone = items.pop(i)
                self.allow.discard(gone[7:])
                self.set_exclusions(EXCLUDED - {gone})
                box.delete(i)
        ttk.Button(win, text="Xóa mục chọn", command=remove).pack(pady=8)

    def check_exclusions(self):
        with self.excl_lock:
            extra = load_exclusions() - EXCLUDED
            if not extra:
                return
            save_exclusions(EXCLUDED)  # gỡ ngay, chỉ giữ nếu người dùng đồng ý
        for item in extra:
            self.log(80, item, "Mục loại trừ bị thêm ngoài ứng dụng, đã gỡ")
            self.asks.put((f"Có chương trình tự thêm vào danh sách loại trừ:\n{item}\n\nBạn có muốn GIỮ mục này?",
                           lambda item=item: self.set_exclusions(EXCLUDED | {item}), None))

    # ---------- cài đặt bảo mật ----------
    def enabled(self, feature):
        return SETTINGS[feature]

    def toggle_guard(self):
        if not self.guard_var.get() and not messagebox.askyesno("Tắt bảo vệ", "Tắt toàn bộ bảo vệ thời gian thực?"):
            return self.guard_var.set(True)
        super().toggle_guard()

    def show_settings(self):
        win = tk.Toplevel(self.root)
        win.title("Cài đặt bảo mật")
        for key, label in FEATURES.items():
            var = tk.BooleanVar(win, value=SETTINGS[key])
            ttk.Checkbutton(win, text=label, variable=var,
                            command=lambda k=key, v=var: self.set_feature(k, v)).pack(anchor="w", padx=24, pady=4)

    def set_feature(self, key, var):
        on = var.get()
        if not on and not messagebox.askyesno("Tắt bảo vệ", f"Tắt \"{FEATURES[key]}\"? Máy sẽ kém an toàn hơn."):
            return var.set(True)
        try:
            with self.excl_lock:
                save_settings({**SETTINGS, key: on})
                SETTINGS[key] = on
        except OSError as e:
            var.set(SETTINGS[key])
            return self.asks.put((f"Không lưu được cài đặt (cần Admin): {e}", None, None))
        guard.RANSOM_SCAN = SETTINGS["ransom"]
        guard.CACHE.clear()
        self.cache.clear()
        self.log(0 if on else 50, "", f"{FEATURES[key]}: {'BẬT' if on else 'TẮT'}")

    def check_settings(self):
        with self.excl_lock:
            if load_settings() == SETTINGS:
                return
            save_settings(SETTINGS)  # không nhận thay đổi từ bên ngoài app
        self.log(80, "", "Cài đặt bảo mật bị sửa ngoài ứng dụng, đã khôi phục")

    def block_path(self, path, msg):
        if threading.current_thread() is threading.main_thread():  # người dùng chủ động bấm
            threading.Thread(target=super().block_path, args=(path, msg), daemon=True).start()
        elif SETTINGS["auto"]:
            super().block_path(path, msg)
        elif (path, "ask") not in self.checked:
            self.checked.add((path, "ask"))
            self.log(80, path, f"Tự động cách ly đang tắt: {msg}")
            self.asks.put((f"Phát hiện mối đe dọa:\n{path}\n{msg}\n\nCách ly ngay?",
                           lambda: self.block_path(path, msg), None))

    # ---------- USB / ổ mới ----------
    def drive_watch(self):
        known = {p.mountpoint for p in psutil.disk_partitions()}
        while True:
            self.device_event.wait(3)
            self.device_event.clear()
            try:
                now = {p.mountpoint for p in psutil.disk_partitions()}
                for drive in now - known:
                    if self.enabled("net"):
                        self.scan_drive(drive)
                known = now
            except Exception as e:
                self.log(0, "", f"Lỗi giám sát ổ đĩa: {e}")

    def scan_drive(self, drive):
        self.log(0, drive, "Phát hiện ổ đĩa mới, đang quét thư mục gốc")
        with os.scandir(drive) as it:
            entries = [(e, e.stat().st_file_attributes) for e in it]
        hidden_dirs = {e.name.lower() for e, attr in entries if e.is_dir() and attr & 2}
        count = 0
        for e, attr in entries:
            name, hidden = e.name.lower(), attr & 2
            if not e.is_file() or not (hidden or name == "autorun.inf" or name.endswith(ROOT_RISKY)):
                continue
            try:
                score, why = self.scan(e.path)
                if name == "autorun.inf":
                    cmds = re.findall(r"(?im)^\s*(?:open|shellexecute|shell\\\w+\\command)\s*=\s*(.+?)\s*$",
                                      guard.read_text(e.path))
                    if cmds:
                        score, why = score + 60, why + ["autorun.inf tự chạy: " + ", ".join(cmds)]
                if hidden and name.endswith(ROOT_RISKY):
                    score, why = score + 40, why + ["File thực thi bị ẩn"]
                if name.endswith(".lnk") and name[:-4] in hidden_dirs:
                    score, why = score + 80, why + ["Shortcut giả thư mục bị ẩn (sâu USB)"]
                count += 1
                if score >= 70:
                    self.block_path(e.path, "; ".join(why))
                else:
                    self.log(score, e.path, "; ".join(why) or "Đã quét, chưa thấy gì")
            except OSError:
                self.log(0, e.path, "File bị khóa hoặc không đọc được")
        self.toast(f"Đã quét {count} file ở gốc ổ {drive}")

    # ---------- micro, camera, loại trừ ----------
    def sensor_watch(self):
        active, defender = set(), defender_exclusions()
        while True:
            try:
                self.check_exclusions()
                self.check_settings()
                now = devices_in_use()
                for label, app in now - active:
                    score, who = 0, "ứng dụng Microsoft Store"
                    if os.path.isfile(app):
                        status, signer = signature(app)
                        score, who = (0, signer) if status == "Valid" else (60, "không có chữ ký hợp lệ")
                    msg = f"{os.path.basename(app)} đang dùng {label} ({who})"
                    self.log(score, app, msg)
                    self.toast(msg)
                active = now
                current = defender_exclusions()
                for item in current - defender:
                    self.log(70, item, "Windows Defender vừa bị thêm loại trừ")
                defender = current
            except Exception as e:
                self.log(0, "", f"Lỗi giám sát: {e}")
            time.sleep(3)

    # ---------- giám sát mạng ----------
    def net_watch(self):
        ips, nets, domains = load_blacklist()
        names, seen, tick = {}, set(), 0

        def bad_domain(d):
            parts = d.split(".")
            return any(".".join(parts[i:]) in domains for i in range(len(parts) - 1))

        while True:
            if not self.enabled("net"):
                time.sleep(5)
                continue
            try:
                if tick % 12 == 0:  # mỗi phút đọc DNS cache
                    out = guard.sh([POWERSHELL, "-NoProfile", "-Command",
                                    "Get-DnsClientCache | % { $_.Entry + ' ' + $_.Data }"]).stdout
                    for line in out.decode("utf-8", "ignore").splitlines():
                        words = line.split()
                        if len(words) == 2:
                            domain = words[0].lower().rstrip(".")
                            names[words[1]] = domain
                            if bad_domain(domain) and domain not in seen:
                                seen.add(domain)
                                self.log(60, "", f"Máy vừa truy vấn tên miền đen: {domain}")
                for c in psutil.net_connections("inet"):
                    if not c.raddr or not c.pid:
                        continue
                    ip, port = c.raddr.ip.removeprefix("::ffff:"), c.raddr.port
                    if (c.pid, ip) in seen:
                        continue
                    seen.add((c.pid, ip))
                    try:
                        addr, proc = ipaddress.ip_address(ip), psutil.Process(c.pid)
                        exe, domain = proc.exe(), names.get(ip, "")
                        reason = ""
                        if ip in ips or any(addr in n for n in nets):
                            reason = "IP trong blacklist"
                        elif bad_domain(domain):
                            reason = f"tên miền đen {domain}"
                        elif port in MINING_PORTS and addr.is_global and signature(exe)[0] != "Valid":
                            reason = "cổng hay dùng để đào coin/điều khiển từ xa, app không chữ ký"
                        if reason:
                            msg = f"IP {ip}:{port} ({proc.name()}, PID {c.pid}): {reason}"
                            self.log(70, exe, msg)
                            self.asks.put((msg + "\n\nChặn IP này bằng tường lửa?",
                                           lambda ip=ip: block_ip(ip), None))
                    except (psutil.Error, ValueError):
                        pass
            except Exception as e:
                self.log(0, "", f"Lỗi giám sát mạng: {e}")
            tick += 1
            time.sleep(5)

    def block_selected_ip(self):
        for iid in self.tree.selection():
            m = re.match(r"IP (\S+):\d+ ", self.tree.set(iid, "why"))
            if m and messagebox.askyesno("Tường lửa", f"Chặn IP {m.group(1)}?"):
                try:
                    block_ip(m.group(1))
                    messagebox.showinfo("Tường lửa", "Đã chặn.")
                except (OSError, ValueError) as e:
                    messagebox.showerror("Lỗi", str(e))

    def unblock_ip(self):
        ip = simpledialog.askstring("Bỏ chặn", "Nhập IP cần bỏ chặn:")
        if ip:
            r = guard.sh([NETSH, "advfirewall", "firewall", "delete", "rule", f"name=MiniAV {ip.strip()}"])
            messagebox.showinfo("Tường lửa", "Không tìm thấy luật." if r.returncode else "Đã bỏ chặn.")

def main():
    procscan.main(ShieldApp)

if __name__ == "__main__":
    main()
