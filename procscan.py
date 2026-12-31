"""Bản đầy đủ (Windows): bật SeDebugPrivilege, quét tiến trình hệ thống và RAM."""
import ctypes, os, re, sys
import tkinter as tk
from ctypes import wintypes
from tkinter import ttk, messagebox
import psutil
import mini_antivirus as av
import protection
import guard
import scans

WINDIR = os.getenv("SystemRoot", r"C:\Windows").lower() + os.sep
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe", "smss.exe", "wininit.exe"}

class LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]

class MBI(ctypes.Structure):  # MEMORY_BASIC_INFORMATION
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD), ("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD), ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
adv = ctypes.WinDLL("advapi32", use_last_error=True)
k32.GetCurrentProcess.restype = k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
adv.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID)]
adv.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(TOKEN_PRIVILEGES),
                                      wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]

def enable_debug_privilege():
    token = wintypes.HANDLE()
    # TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(token)):
        return False
    try:
        tp = TOKEN_PRIVILEGES(1)
        if not adv.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(tp.Privileges[0].Luid)):
            return False
        tp.Privileges[0].Attributes = 0x2  # SE_PRIVILEGE_ENABLED
        ok = adv.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        return bool(ok) and ctypes.get_last_error() == 0  # 1300: không được cấp
    finally:
        k32.CloseHandle(token)

def is_critical(p):
    """Kill các tiến trình này có thể làm Windows màn hình xanh hoặc treo."""
    if p.pid <= 4:
        return True
    if p.name().lower() not in protection.CRITICAL:
        return False
    exe = p.exe().lower()
    return not exe or exe.startswith(protection.TRUSTED)

def safe_kill_tree(p):
    for child in p.children(recursive=True):
        try:
            if not is_critical(child):
                child.kill()
        except psutil.Error:
            pass
    if is_critical(p):
        raise psutil.AccessDenied(p.pid)
    p.kill()

protection.kill_tree = safe_kill_tree
protection.CRITICAL.update({"memory compression", "secure system", "lsaiso.exe", "fontdrvhost.exe",
                            "logonui.exe", "trustedinstaller.exe", "tiworker.exe"})
protection.OWN.add(os.path.normcase(sys.executable))  # không tự cách ly chính mình

def scan_memory(pid):
    """Tìm file PE nạp lén trong vùng nhớ riêng có quyền thực thi (dấu hiệu tiêm mã)."""
    handle = k32.OpenProcess(0x0400 | 0x0010, False, pid)  # QUERY_INFORMATION | VM_READ
    if not handle:
        return 0, []
    info, address, score, why = MBI(), 0, 0, []
    try:
        while not score and k32.VirtualQueryEx(handle, address, ctypes.byref(info), ctypes.sizeof(info)):
            base = info.BaseAddress or 0
            # MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE*
            if info.State == 0x1000 and info.Type == 0x20000 and info.Protect in (0x10, 0x20, 0x40, 0x80):
                buf = ctypes.create_string_buffer(min(info.RegionSize, 4 << 20))
                got = ctypes.c_size_t()
                if k32.ReadProcessMemory(handle, base, buf, len(buf), ctypes.byref(got)):
                    data = buf.raw[:got.value]
                    if data[:2] == b"MZ" and b"This program cannot be run" in data[:1024]:
                        score, why = 70, ["Có PE ẩn trong RAM (nghi bị tiêm mã)"] + av.check_pe(data)[1]
            address = base + info.RegionSize
    finally:
        k32.CloseHandle(handle)
    return score, why

class ProcApp(guard.GuardApp):
    def __init__(self, root, debug_ok):
        self.found = {}
        super().__init__(root)
        bar = ttk.Frame(root, padding=(8, 0, 8, 4))
        bar.pack(fill="x", before=self.tree)
        for text, job in (("Smart Scan", scans.smart), ("Deep Scan", scans.deep), ("Applications Scan", scans.apps)):
            ttk.Button(bar, text=text,
                       command=lambda job=job: self.start(lambda r: job(self, r))).pack(side="left", padx=(0, 4))
        ttk.Button(bar, text="Kill tiến trình đang chọn", command=self.kill_selected).pack(side="left", padx=4)
        ttk.Label(bar, text="SeDebugPrivilege: " + ("BẬT" if debug_ok else "TẮT (cần Admin)")).pack(side="left")

    def process_scan(self, report):
        self.found, total, denied = {}, 0, 0
        for p in psutil.process_iter():
            if self.cancel.is_set():
                break
            try:
                name, exe = p.name().lower(), p.exe()
                args = " ".join(p.cmdline()).lower() if name in protection.SHELLS else ""
            except psutil.Error:
                denied += 1
                continue
            low = exe.lower()
            if p.pid == os.getpid() or (getattr(sys, "frozen", False) and low == sys.executable.lower()):
                continue
            total += 1
            self.q.put(("status", f"Đang quét {name} (PID {p.pid})"))
            try:
                score, why = av.scan_file(exe) if exe else (0, [])
            except OSError:  # gồm PermissionError: file bị hệ thống khóa
                score, why = 0, []
            if low.startswith(protection.TRUSTED) and score < 100:
                score, why = 0, []  # thư mục hệ thống: chỉ tin chữ ký mã độc
            if name in SYSTEM_NAMES and low and not low.startswith(WINDIR):
                score, why = score + 80, why + ["Giả mạo tiến trình hệ thống"]
            if re.search(guard.HIDDEN, args):
                score, why = score + 50, why + ["Lệnh chạy ẩn hoặc mã hóa"]
            if name != "lsass.exe":  # không đọc bộ nhớ chứa mật khẩu
                extra = scan_memory(p.pid)
                score, why = score + extra[0], why + extra[1]
            if score >= 40:
                self.found[p.pid] = p
                report(min(score, 100), exe, f"PID {p.pid} ({name}): " + "; ".join(why))
        self.summary = f"Đã quét {total} tiến trình, {len(self.found)} đáng ngờ, {denied} bị chặn truy cập"

    def kill_selected(self):
        for iid in self.tree.selection():
            text = self.tree.set(iid, "why")
            m = re.match(r"PID (\d+)", text)
            p = self.found.get(int(m.group(1))) if m else None
            if p and messagebox.askyesno("Kill tiến trình", text + "\n\nKết thúc tiến trình này?"):
                try:
                    safe_kill_tree(p)
                    self.status["text"] = f"Đã kill PID {p.pid}. Có thể bấm Cách ly mục chọn."
                except psutil.Error:
                    messagebox.showerror("Không kill được", "Tiến trình đã thoát hoặc được Windows bảo vệ.")

    def isolate(self):
        paths = [str(self.items.get(i, "")).lower() for i in self.tree.selection()]
        if any(x.startswith(WINDIR) and "\\temp\\" not in x for x in paths):
            return messagebox.showwarning("Từ chối", "Không cách ly file hệ thống Windows.")
        super().isolate()

def main(app=None):
    root = tk.Tk()
    root.withdraw()
    if guard.elevate():
        return
    debug_ok = enable_debug_privilege()
    me = psutil.Process()
    me.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
    me.ionice(psutil.IOPRIO_LOW)
    root.deiconify()
    (app or ProcApp)(root, debug_ok)
    root.mainloop()

if __name__ == "__main__":
    main()
