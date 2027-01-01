"""Chống phá hoại (Windows): canh MBR/GPT, chống màn hình xanh, chống GDI malware.
Chạy ở user mode nên KHÔNG chặn được lệnh ghi đĩa, chỉ phát hiện và khôi phục nhanh.
"""
import ctypes, os, threading, time, winreg, zlib
from ctypes import wintypes
import psutil
import mini_antivirus as av
import protection
import procscan
import gdiblock
from procscan import TOKEN_PRIVILEGES, adv, k32

REG_KEY, REG64 = r"SOFTWARE\MiniAntivirus", winreg.KEY_WOW64_64KEY  # HKLM: chỉ Admin ghi được
POLICY = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
SPAN = 64 << 10  # vùng đầu ổ đĩa được canh (MEMZ ghi đè đúng 64 KB này)
# Dấu hiệu GDI malware: lấy được vùng vẽ toàn màn hình + dùng từ 2 nhóm hiệu ứng trở lên.
# CreateCompatibleDC, SelectObject, LoadIcon... không tính vì app nào cũng dùng.
SCREEN_DC = (b"GetDC", b"GetWindowDC", b"CreateDCA", b"CreateDCW")
EFFECTS = ((b"BitBlt", b"StretchBlt", b"PlgBlt", b"MaskBlt"),  # sao chép, co giãn, xoay
           (b"PatBlt", b"InvertRect"),                         # đảo màu, nhấp nháy
           (b"CreateDIBSection", b"GetBitmapBits", b"SetBitmapBits", b"AlphaBlend"),  # sửa pixel
           (b"DrawIcon", b"Ellipse", b"Rectangle", b"Polygon"))  # vẽ hình, rải icon
DANGEROUS = ("SeShutdownPrivilege", "SeDebugPrivilege", "SeLoadDriverPrivilege")
INTERPRETERS = protection.SHELLS | {"python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe"}

ntdll, user32 = ctypes.WinDLL("ntdll"), ctypes.WinDLL("user32")
H, D = wintypes.HANDLE, wintypes.DWORD
ENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
ntdll.NtSetInformationProcess.argtypes = ntdll.NtSetInformationThread.argtypes = [H, ctypes.c_int, ctypes.c_void_p, D]
k32.IsProcessCritical.argtypes = [H, ctypes.POINTER(wintypes.BOOL)]
k32.OpenThread.restype = k32.CreateFileW.restype = H
k32.OpenThread.argtypes = [D, wintypes.BOOL, D]
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, D, D, ctypes.c_void_p, D, D, H]
k32.DeviceIoControl.argtypes = [H, D, ctypes.c_void_p, D, ctypes.c_void_p, D, ctypes.POINTER(D), ctypes.c_void_p]
k32.SetProcessWorkingSetSize.argtypes = [H, ctypes.c_size_t, ctypes.c_size_t]
user32.GetGuiResources.argtypes = [H, D]
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(D)]
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.EnumWindows.argtypes = [ENUMPROC, wintypes.LPARAM]
user32.RedrawWindow.argtypes = [wintypes.HWND, ctypes.c_void_p, H, wintypes.UINT]

def trim_memory():  # trả trang nhớ nhàn rỗi cho Windows khi thu xuống khay
    k32.SetProcessWorkingSetSize(k32.GetCurrentProcess(), -1, -1)

# ---------- MBR / GPT: phân tích (không đụng ổ đĩa) ----------
def le(b, start, size=4):
    return int.from_bytes(b[start:start + size], "little")

def gpt_sector(b):
    """Cỡ sector nếu là đĩa GPT (512/4096), 0 nếu là đĩa MBR."""
    return next((s for s in (512, 4096) if b[s:s + 8] == b"EFI PART"), 0)

def gpt_table(b, s):
    """(dữ liệu bảng phân vùng, độ dài theo header, cỡ mỗi mục)."""
    start, count, size = le(b, s + 72, 8) * s, le(b, s + 80), le(b, s + 84)
    return b[start:start + count * size], count * size, size

def valid(b, s):
    """Bảng phân vùng còn nguyên vẹn không (s: cỡ sector GPT, 0 nếu MBR)."""
    if b[510:512] != b"\x55\xaa":
        return False
    if not s:
        parts = [b[446 + 16 * i:462 + 16 * i] for i in range(4)]
        return any(p[4] for p in parts) and all(p[0] in (0, 0x80) for p in parts)
    size = le(b, s + 12)
    if b[s:s + 8] != b"EFI PART" or not 92 <= size <= s:
        return False
    header = bytearray(b[s:s + size])
    header[16:20] = bytes(4)
    table, length, _ = gpt_table(b, s)
    return zlib.crc32(header) == le(b, s + 16) and len(table) == length and zlib.crc32(table) == le(b, s + 88)

def span(b):
    """Số byte được canh: tối đa 64 KB và không lấn vào phân vùng đầu tiên."""
    s = gpt_sector(b)
    if s:
        table, _, size = gpt_table(b, s)
        starts = [le(table, i + 32, 8) * s for i in range(0, len(table), size or 128) if any(table[i:i + 16])]
    else:
        starts = [le(b, 454 + 16 * i) * 512 for i in range(4) if b[450 + 16 * i]]
    return min([SPAN] + [x for x in starts if x])

def judge(old, new):
    """same | attack (phá hoại: khôi phục ngay) | changed (đổi phân vùng hợp lệ: hỏi lại)."""
    if old == new:
        return "same"
    if old[:440] != new[:440] or not valid(new, gpt_sector(old)):
        return "attack"
    return "changed"

# ---------- MBR / GPT: đọc ghi ----------
def read_disk(n, size=SPAN):
    with open(rf"\\.\PhysicalDrive{n}", "rb", buffering=0) as f:
        data = f.read(size)
    if len(data) != size:
        raise OSError("Đọc thiếu dữ liệu ổ đĩa")
    return data

def write_disk(n, data):
    with open(rf"\\.\PhysicalDrive{n}", "r+b", buffering=0) as f:
        if f.write(data) != len(data):
            raise OSError("Ghi thiếu dữ liệu ổ đĩa")

def system_disk():
    handle = k32.CreateFileW("\\\\.\\" + os.getenv("SystemDrive", "C:"), 0, 3, None, 3, 0, None)
    out, got = ctypes.create_string_buffer(64), D()
    ok = k32.DeviceIoControl(handle, 0x560000, None, 0, out, 64, ctypes.byref(got), None)  # disk extents
    k32.CloseHandle(handle)
    return le(out.raw, 8) if ok else 0

def load_base(n):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REG_KEY, 0, winreg.KEY_READ | REG64) as k:
            return zlib.decompress(winreg.QueryValueEx(k, f"Disk{n}")[0])
    except (OSError, zlib.error):
        return None

def save_base(n, data):
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, REG_KEY, 0, winreg.KEY_WRITE | REG64) as k:
        winreg.SetValueEx(k, f"Disk{n}", 0, winreg.REG_BINARY, zlib.compress(data))

# ---------- chống màn hình xanh ----------
def flagged(pid):
    """Tiến trình đang mang cờ CRITICAL (kill là màn hình xanh)?"""
    handle = k32.OpenProcess(0x1000, False, pid)
    flag = wintypes.BOOL()
    result = bool(handle and k32.IsProcessCritical(handle, ctypes.byref(flag)) and flag.value)
    if handle:
        k32.CloseHandle(handle)
    return result

def gdi_used(exe):
    names = ("GetDC", "GetWindowDC", "BitBlt", "StretchBlt", "PlgBlt", "PatBlt", "MaskBlt", "AlphaBlend",
             "TransparentBlt", "InvertRect", "SetPixel", "DrawIcon", "Ellipse", "Polygon", "TextOut", "SetDIBits")
    try:
        with open(exe, "rb") as f:
            data = f.read(10 << 20)
    except OSError:
        return "không đọc được file"
    return ", ".join(n for n in names if n.encode() in data) or "không thấy tên hàm (nạp động hoặc bị nén)"

def uncritical(pid):
    """Gỡ cờ CRITICAL của tiến trình và luồng, để kill nó không gây BSOD."""
    was, zero = False, D(0)
    handle = k32.OpenProcess(0x1000 | 0x0200, False, pid)  # QUERY_LIMITED | SET_INFORMATION
    if handle:
        flag = wintypes.BOOL()
        if k32.IsProcessCritical(handle, ctypes.byref(flag)) and flag.value:
            was = ntdll.NtSetInformationProcess(handle, 29, ctypes.byref(zero), 4) == 0
        k32.CloseHandle(handle)
    try:
        threads = psutil.Process(pid).threads()
    except psutil.Error:
        threads = []
    for t in threads:
        thread = k32.OpenThread(0x0020, False, t.id)  # THREAD_SET_INFORMATION
        if thread:
            ntdll.NtSetInformationThread(thread, 18, ctypes.byref(zero), 4)  # ThreadBreakOnTermination
            k32.CloseHandle(thread)
    return was

def strip_privileges(pid):
    """Tước quyền tắt máy/debug/nạp driver: NtRaiseHardError và cờ CRITICAL sẽ thất bại."""
    handle = k32.OpenProcess(0x1000, False, pid)
    if not handle:
        return False
    token = H()
    try:
        if not adv.OpenProcessToken(handle, 0x0020 | 0x0008, ctypes.byref(token)):
            return False
        ok = True
        for name in DANGEROUS:
            tp = TOKEN_PRIVILEGES(1)
            if adv.LookupPrivilegeValueW(None, name, ctypes.byref(tp.Privileges[0].Luid)):
                tp.Privileges[0].Attributes = 0x4  # SE_PRIVILEGE_REMOVED
                ok = bool(adv.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)) and ok
        return ok
    finally:
        if token:
            k32.CloseHandle(token)
        k32.CloseHandle(handle)

def family(p):
    """p, con cháu của p và mọi bản sao cùng file chạy (kiểu watchdog của MEMZ)."""
    out = [p, *p.children(recursive=True)]
    exe = p.exe()
    if exe and p.name().lower() not in INTERPRETERS and not exe.lower().startswith(protection.TRUSTED):
        out += [q for q in psutil.process_iter(["exe"]) if q.info["exe"] == exe]
    return out

def kill_tree(p):
    """Đóng băng CẢ NHÓM rồi mới kill, để không bản nào kịp tự gây màn hình xanh."""
    if procscan.is_critical(p):
        raise psutil.AccessDenied(p.pid)
    group = {}
    for _ in range(2):  # lượt 2 bắt bản sao vừa đẻ thêm
        for q in family(p):
            try:
                if q.pid != os.getpid() and q.pid not in group and not procscan.is_critical(q):
                    group[q.pid] = q
                    q.suspend()
            except psutil.Error:
                pass
    stuck = []
    for pid in list(group):
        uncritical(pid)
        if flagged(pid):  # không gỡ được cờ: giữ đóng băng, kill lúc này là màn hình xanh
            stuck.append(group.pop(pid).pid)
    for q in group.values():
        try:
            q.kill()
        except psutil.NoSuchProcess:
            pass
    if stuck:
        raise psutil.AccessDenied(stuck[0])

protection.kill_tree = procscan.safe_kill_tree = kill_tree

# ---------- chống GDI malware ----------
def draws_screen(path):
    with open(path, "rb") as f:
        data = f.read(4 << 20)
    return (any(x in data for x in SCREEN_DC)
            and sum(any(x in data for x in group) for group in EFFECTS) >= 2)

def has_window(pid):
    found = []
    def each(hwnd, _):
        owner = D()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            found.append(hwnd)
        return True
    user32.EnumWindows(ENUMPROC(each), 0)
    return bool(found)

def gdi_objects(pid):
    handle = k32.OpenProcess(0x1000, False, pid)
    if not handle:
        return 0
    count = user32.GetGuiResources(handle, 0)
    k32.CloseHandle(handle)
    return count

def repaint():  # vẽ lại toàn màn hình, xóa hiệu ứng GDI còn sót
    user32.RedrawWindow(None, None, None, 0x585)

def locks():
    found = set()
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for name in ("DisableTaskMgr", "DisableRegistryTools"):
            try:
                with winreg.OpenKey(root, POLICY, 0, winreg.KEY_READ | REG64) as k:
                    if winreg.QueryValueEx(k, name)[0]:
                        found.add((root, name))
            except OSError:
                pass
    return found

class Defense:
    def __init__(self, app):
        self.app, self.lock = app, threading.RLock()
        self.disks, self.watched = {}, {}
        self.held, self.allowed, self.noted = set(), set(), set()
        self.blocked, self.gdi_lock = {}, threading.Lock()  # tiến trình đang bị chặn vẽ
        self.locks = locks()  # khóa có sẵn từ trước (chính sách công ty) thì giữ nguyên

    def start(self):
        for job in (self.loop, self.hotkey):
            threading.Thread(target=job, daemon=True).start()

    def on(self, feature):
        return self.app.guard is not None and self.app.enabled(feature)

    def untrusted(self, p):
        """Trả về đường dẫn exe nếu là phần mềm lạ (ngoài thư mục hệ thống, không chữ ký)."""
        exe = p.exe()
        # "Registry", "MemCompression"... là tiến trình của nhân Windows, exe() không phải đường dẫn thật
        if (not exe or not os.path.isabs(exe) or p.pid == os.getpid() or exe.lower().startswith(protection.TRUSTED)
                or os.path.normcase(exe) in protection.OWN or self.app.is_safe(exe)):
            return ""
        return exe

    strangers = set()  # tiến trình lạ đã gặp

    def clear_critical(self, tick):
        """Malware có thể đặt cờ CRITICAL sau khi đã chạy một lúc, nên phải dò lại mỗi giây."""
        for pid in psutil.pids():
            if pid == os.getpid() or not flagged(pid):
                continue
            try:
                p = psutil.Process(pid)
                exe = p.exe()
                if (not os.path.isabs(exe) or exe.lower().startswith(protection.TRUSTED)
                        or self.app.is_signed(exe)):
                    continue
                if uncritical(pid):
                    self.critical_found(p, exe)
            except (psutil.Error, OSError):
                pass
        if tick % 5 == 0:
            for pid in list(self.strangers):
                if psutil.pid_exists(pid):
                    uncritical(pid)  # gỡ cả cờ đặt trên từng luồng
                else:
                    self.strangers.discard(pid)

    def critical_found(self, p, exe):
        """Đã gỡ cờ CRITICAL của phần mềm lạ. Nếu còn vẽ đè màn hình (GDI malware) thì diệt và cách ly ngay."""
        try:
            if draws_screen(exe) and not self.app.trusted_by_user(exe):
                kill_tree(p)  # đóng băng cả nhóm và bản sao, gỡ cờ, kiểm tra lại rồi mới kill
                self.app.log(100, exe, "GDI malware đặt cờ CRITICAL: đã diệt, không bị màn hình xanh")
                self.app.block_path(exe, "GDI malware")
            else:
                self.app.suspend_ask(p, "Tự đặt cờ CRITICAL (bẫy màn hình xanh), đã gỡ cờ")
        except psutil.AccessDenied:
            self.app.log(90, exe, "Không gỡ được cờ CRITICAL: đang giữ đóng băng, đừng End task")
        except (psutil.Error, OSError) as e:
            self.app.log(80, exe, f"Không diệt được: {e}")

    def on_process(self, pid):
        try:
            p = psutil.Process(pid)
            exe = self.untrusted(p)
            if not exe:
                return
            self.strangers.add(pid)
            if self.on("bsod"):
                if uncritical(pid):
                    self.critical_found(p, exe)
                if strip_privileges(pid) and exe not in self.noted:
                    self.noted.add(exe)
                    self.app.log(0, exe, "App chưa ký số: đã tước quyền tắt máy/debug/nạp driver")
            if self.on("gdi") and exe not in self.allowed and draws_screen(exe):
                p.cpu_percent()  # đặt mốc đo CPU
                self.watched[pid] = p
                if self.on("gdi_strict"):
                    self.muzzle(p)
        except (psutil.Error, OSError):
            pass

    # ---------- đóng băng / kết thúc ----------
    def freeze(self, procs, reason, gdi=False):
        """Đóng băng trước (hoàn tác được), người dùng quyết định sau."""
        frozen = []
        for p in procs:
            try:
                if p.pid not in self.held:
                    exe = p.exe()  # lấy trước khi đóng băng, lỗi thì không bỏ quên tiến trình bị treo
                    p.suspend()
                    self.held.add(p.pid)
                    frozen.append((p, exe))
            except psutil.Error:
                pass
        if not frozen:
            return 0
        repaint()
        names = "\n".join(f"{os.path.basename(exe)} (PID {p.pid})" for p, exe in frozen[:8])
        self.app.log(80, frozen[0][1], f"{reason}; đã đóng băng {len(frozen)} tiến trình")
        actions = [lambda: self.finish(frozen), lambda: self.resume(frozen)]
        question = "Kết thúc chúng? (No = cho chạy tiếp)"
        if gdi:  # thêm lựa chọn thứ ba; đóng hộp thoại (Cancel) = chặn vẽ cho an toàn
            actions.append(lambda: self.resume(frozen, muzzled=True))
            question = "Yes = kết thúc\nNo = cho chạy bình thường (app quen)\nCancel = cho chạy nhưng CHẶN VẼ"
        self.app.asks.put((f"{reason}\n\nĐã đóng băng {len(frozen)} tiến trình:\n{names}\n\n{question}", *actions))
        return len(frozen)

    def finish(self, frozen):
        for p, _ in frozen:
            self.held.discard(p.pid)
            try:
                kill_tree(p)
            except psutil.Error:
                pass
        repaint()

    def resume(self, frozen, muzzled=False):
        for p, exe in frozen:
            self.app.trust(exe)
            try:
                if muzzled:
                    if not self.muzzle(p):
                        self.app.log(80, exe, "Không chặn vẽ được, tiến trình vẫn bị đóng băng")
                        continue
                else:
                    self.allowed.add(exe)  # không tự đóng băng lại vì GDI (phím khẩn cấp vẫn áp dụng)
                self.held.discard(p.pid)
                p.resume()
            except psutil.Error:
                pass

    # ---------- chặn vẽ từng tiến trình ----------
    def muzzle(self, p):
        """Chặn các hàm vẽ trong riêng tiến trình p. True nếu nó đang bị chặn."""
        with self.gdi_lock:
            if p in self.blocked:
                return bool(self.blocked[p])
            try:
                uncritical(p.pid)  # lỡ nó lỗi vì bị chặn thì cũng không gây BSOD
                undo = gdiblock.block(p.pid)
                if undo:
                    self.blocked[p] = undo
                    self.app.log(60, p.exe(), f"Đã chặn vẽ đè màn hình (PID {p.pid}). File dùng: {gdi_used(p.exe())}")
                return bool(undo)  # rỗng: chưa nạp xong, lượt sau thử lại
            except (OSError, psutil.Error) as e:
                self.blocked[p] = []  # không thử lại liên tục
                self.app.log(60, "", f"Không chặn vẽ được PID {p.pid}: {e}")
                return False

    def suspects(self, max_age=None):
        out = []
        for p in psutil.process_iter():
            try:
                if (max_age is None or time.time() - p.create_time() < max_age) and self.untrusted(p):
                    out.append(p)
            except (psutil.Error, OSError):
                pass
        return out

    def panic(self):
        if not self.freeze(self.suspects(), "Đóng băng khẩn cấp"):
            repaint()
            self.app.asks.put(("Khẩn cấp: không thấy tiến trình lạ nào đang chạy.", None, None))

    def hotkey(self):
        if not user32.RegisterHotKey(None, 1, 0x4007, ord("K")):  # Ctrl+Alt+Shift+K
            return self.app.log(0, "", "Không đăng ký được phím khẩn cấp Ctrl+Alt+Shift+K")
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if msg.message == 0x0312:  # WM_HOTKEY
                self.panic()

    # ---------- canh MBR ----------
    def arm(self, n):
        """Bắt đầu canh ổ n. Khác bản lưu từ lần trước thì hỏi, không tự ghi đè."""
        self.disks[n] = None  # None = chưa canh (đang chờ trả lời hoặc lỗi)
        saved = load_base(n)
        if saved is None:
            now = read_disk(n)
            now = now[:span(now)]
            if not valid(now, gpt_sector(now)):
                return self.app.log(40, "", f"Ổ {n}: bảng phân vùng lạ, không lấy làm bản chuẩn")
            save_base(n, now)
            self.disks[n] = now
            return self.app.log(0, "", f"Đã sao lưu MBR/GPT ổ {n}")
        now = read_disk(n, len(saved))
        if now == saved:
            self.disks[n] = saved
        else:
            self.ask_layout(n, saved, now, "MBR/GPT khác với lần canh trước")

    def ask_layout(self, n, old, new, why):
        def keep():
            with self.lock:
                data = new[:span(new)]
                save_base(n, data)
                self.disks[n] = data
        def back():
            with self.lock:
                self.disks[n] = old
                self.restore(n, old)
        boot = " MÃ KHỞI ĐỘNG đã bị đổi!" if old[:440] != new[:440] else ""
        self.app.log(70 if boot else 40, "", f"Ổ {n}: {why}.{boot}")
        self.app.asks.put((f"Ổ {n}: {why}.{boot}\n\nNếu do bạn hoặc Windows làm (chia ổ, cài hệ điều hành), "
                           "chọn Yes để chấp nhận.\nChọn No để khôi phục bản cũ.", keep, back))

    def restore(self, n, good):
        try:  # giữ lại bản bị thay, lỡ khôi phục nhầm còn lấy lại được
            os.makedirs(av.QDIR, exist_ok=True)
            with open(os.path.join(av.QDIR, f"mbr_disk{n}_{int(time.time())}.bin"), "wb") as f:
                f.write(read_disk(n, len(good)))
        except OSError:
            pass
        write_disk(n, good)
        if read_disk(n, len(good)) != good:
            raise OSError(f"Khôi phục MBR ổ {n} THẤT BẠI, đừng khởi động lại máy")
        self.app.log(90, "", f"Ổ {n}: đã khôi phục MBR/GPT")

    def check_disk(self, n):
        good = self.disks[n]
        if good is None:
            return
        now = read_disk(n, len(good))
        verdict = judge(good, now)
        if verdict == "attack" and now[:440] == good[:440]:  # có thể công cụ chia ổ đang ghi dở
            time.sleep(1)
            now = read_disk(n, len(good))
            verdict = judge(good, now)
        if verdict == "attack":
            try:
                self.restore(n, good)
            finally:  # khôi phục lỗi thì càng phải đóng băng nghi phạm
                self.freeze(self.suspects(180), f"Có chương trình vừa GHI ĐÈ MBR/GPT ổ {n}")
        elif verdict == "changed":
            self.disks[n] = now
            self.ask_layout(n, good, now, "bảng phân vùng vừa thay đổi")

    def watch_disks(self, numbers):
        if not self.on("mbr"):
            return self.disks.clear()  # bật lại thì so với bản lưu và hỏi, không tự ghi
        for n in numbers:
            with self.lock:
                try:
                    self.check_disk(n) if n in self.disks else self.arm(n)
                except OSError as e:
                    self.disks[n] = None  # ngừng canh ổ lỗi, không lặp cảnh báo
                    self.app.log(80, "", f"Không bảo vệ được ổ {n} (cần Admin?): {e}")

    def check_gdi(self):
        for pid, p in list(self.watched.items()):
            try:
                if not p.is_running():
                    self.watched.pop(pid, None)
                    self.blocked.pop(p, None)
                elif self.on("gdi_strict") and self.muzzle(p):
                    pass  # nghiêm ngặt: đã chặn ngay; chặn lỗi thì vẫn xét đóng băng bên dưới
                elif not self.blocked.get(p) and (gdi_objects(pid) > 3000
                                                or (p.cpu_percent() > 3 and not has_window(pid))):
                    self.watched.pop(pid, None)
                    self.freeze([p], "Nghi GDI malware đang vẽ phá màn hình", gdi=True)
            except psutil.Error:
                self.watched.pop(pid, None)

    def check_locks(self):
        for root, name in locks() - self.locks:
            try:
                with winreg.OpenKey(root, POLICY, 0, winreg.KEY_SET_VALUE | REG64) as k:
                    winreg.DeleteValue(k, name)
                self.app.log(70, "", f"Có chương trình đặt {name}, đã mở khóa lại")
            except OSError as e:
                self.locks.add((root, name))  # không lặp cảnh báo
                self.app.log(70, "", f"Không gỡ được {name}: {e}")

    def loop(self):
        numbers, todo, tick = sorted({0, system_disk()}), psutil.pids(), 0
        while not self.app.uninstalling:
            try:
                if tick % 2 == 0:
                    self.watch_disks(numbers)
                    if self.on("gdi"):
                        self.check_locks()
                while todo:  # một lần: xử lý tiến trình đã chạy từ trước (sau khi sao lưu MBR)
                    self.on_process(todo.pop())
                if self.on("bsod"):
                    self.clear_critical(tick)
                if self.on("gdi"):
                    self.check_gdi()  # không có app nghi vấn thì gần như không tốn gì
            except Exception as e:
                self.app.log(0, "", f"Lỗi lớp chống phá hoại: {e}")
            tick += 1
            time.sleep(1)
