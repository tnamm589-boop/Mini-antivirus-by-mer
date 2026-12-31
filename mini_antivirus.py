"""Mini Antivirus: engine tự viết, chỉ dùng thư viện chuẩn Python 3.9+.
Chạy: python mini_antivirus.py
Thêm SHA-256 mã độc vào hashes.txt (cạnh file này), mỗi dòng: hash hoặc hash,tên
"""
import csv, hashlib, io, json, math, os, queue, re, struct, subprocess, sys, threading, time, uuid, zipfile
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from collections import Counter
import loki

# Bản .exe: __file__ nằm trong thư mục tạm bị xóa khi thoát, nên lưu dữ liệu cạnh file exe
BASE = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
QDIR = os.path.join(BASE, "quarantine")
QINDEX = os.path.join(QDIR, "index.json")
XOR = bytes(i ^ 0xA5 for i in range(256))
EXE = (".exe", ".dll", ".scr", ".com", ".pif", ".sys")
SCRIPT = (".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".wsf")

# ---------------- ENGINE ----------------
def load_hashes():
    db = {"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test"}
    try:
        with open(os.path.join(BASE, "hashes.txt"), encoding="utf-8", errors="ignore") as f:
            for row in csv.reader(f):
                if row and re.fullmatch(r"[0-9a-fA-F]{64}", row[0].strip()):
                    db[row[0].strip().lower()] = row[1] if len(row) > 1 else "Hash độc hại"
    except OSError:
        pass
    db.update(loki.hashes(BASE))
    return db

HASHES = load_hashes()

PE_RULES = [  # (mô tả, chuỗi, số chuỗi tối thiểu, điểm)
    ("API ghi phím (keylogger)", [b"SetWindowsHookEx", b"GetAsyncKeyState", b"GetKeyState", b"GetForegroundWindow"], 3, 30),
    ("API tiêm mã vào tiến trình", [b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread"], 2, 40),
    ("Đọc dữ liệu trình duyệt/ví", [b"Login Data", b"logins.json", b"wallet.dat", b"\\Google\\Chrome\\User Data"], 2, 35),
    ("Gửi dữ liệu qua Discord/Telegram", [b"discord.com/api/webhooks", b"api.telegram.org/bot"], 1, 30),
    ("Ghi thẳng ổ đĩa vật lý (MBR)", [b"\\\\.\\PhysicalDrive", b"\\Device\\Harddisk"], 1, 35),
    ("API gây màn hình xanh", [b"NtRaiseHardError", b"RtlSetProcessIsCritical", b"RtlSetThreadIsCritical"], 1, 35),
    ("Nhiều hiệu ứng GDI", [b"BitBlt", b"StretchBlt", b"PlgBlt", b"PatBlt", b"InvertRect", b"SetBitmapBits",
                            b"AlphaBlend", b"DrawIcon"], 4, 15),
]
SCRIPT_RULES = [  # (mô tả, regex phải cùng khớp, điểm)
    ("PowerShell mã hóa", [r"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}"], 50),
    ("Tải file rồi thực thi", [r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|bitsadmin|urlcache",
                               r"\biex\b|invoke-expression|start-process|wscript\.shell"], 45),
    ("Giải mã base64 rồi chạy", [r"frombase64string", r"\biex\b|invoke-expression"], 45),
    ("Xóa bản sao lưu (ransomware)", [r"vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete"], 75),
    ("Tắt/né Windows Defender", [r"disablerealtimemonitoring|add-mppreference\s+-exclusion"], 55),
]
APK_PERMS = {"BIND_ACCESSIBILITY_SERVICE": 30, "BIND_DEVICE_ADMIN": 20, "READ_SMS": 15, "RECEIVE_SMS": 15,
             "SEND_SMS": 10, "READ_CALL_LOG": 15, "READ_CONTACTS": 5, "RECORD_AUDIO": 10, "CAMERA": 5,
             "ACCESS_FINE_LOCATION": 5, "SYSTEM_ALERT_WINDOW": 10, "REQUEST_INSTALL_PACKAGES": 10}

def entropy(d):
    return -sum(c / len(d) * math.log2(c / len(d)) for c in Counter(d).values()) if d else 0

def check_pe(d):
    score, why = 0, []
    try:
        off = struct.unpack_from("<I", d, 0x3C)[0]
        if d[off:off + 4] == b"PE\0\0":
            n = struct.unpack_from("<H", d, off + 6)[0]
            start = off + 24 + struct.unpack_from("<H", d, off + 20)[0]
            wx = packed = False
            for i in range(min(n, 96)):
                s = start + i * 40
                flags = struct.unpack_from("<I", d, s + 36)[0]
                wx |= bool(flags & 0x80000000 and flags & 0x20000000)
                packed |= d[s:s + 8].startswith((b"UPX", b".aspack", b".themida", b".vmp"))
            if wx: score, why = score + 25, why + ["Vùng mã vừa ghi vừa chạy"]
            if packed: score, why = score + 20, why + ["Bị đóng gói (packer)"]
    except struct.error:
        score, why = 15, ["Cấu trúc PE bất thường"]
    if entropy(d) > 7.2:
        score, why = score + 20, why + ["Entropy cao (nén/mã hóa)"]
    for name, keys, need, pts in PE_RULES:
        if sum(k in d or k.decode().encode("utf-16le") in d for k in keys) >= need:
            score, why = score + pts, why + [name]
    return score, why

def check_apk(path):
    with zipfile.ZipFile(path) as z:
        info = z.getinfo("AndroidManifest.xml")
        if info.file_size > 10_000_000:
            return 40, ["Manifest lớn bất thường"]
        m = z.read(info)
    found = [p for p in APK_PERMS if p.encode() in m or p.encode("utf-16le") in m]
    return sum(APK_PERMS[p] for p in found), (["Quyền nhạy cảm: " + ", ".join(found)] if found else [])

def scan_file(path):
    """Trả về (điểm, danh sách lý do). >=70 nguy hiểm, >=40 nghi ngờ."""
    with open(path, "rb") as f:
        head = f.read(10 << 20)  # cấp phát một lần, không nối bytes liên tục
        hashers = hashlib.sha256(head), hashlib.sha1(head), hashlib.md5(head)  # IOC trộn cả 3 loại
        while chunk := f.read(1 << 20):
            for x in hashers:
                x.update(chunk)
    for x in hashers:
        if x.hexdigest() in HASHES:
            return 100, ["Khớp chữ ký: " + HASHES[x.hexdigest()]]
    h = hashers[0]
    name, low = os.path.basename(path).lower(), path.lower().replace("/", "\\")
    ext = os.path.splitext(name)[1]
    score, why = 0, []
    if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4|zip)\s*\.(exe|scr|bat|cmd|com|pif|vbs|js|ps1)$", name):
        score, why = 50, ["Đuôi file giả mạo (đuôi kép)"]
    if "\u202e" in name:
        score, why = score + 70, why + ["Ký tự đảo chiều tên file"]
    extra = (0, [])
    if head.startswith(b"MZ"):
        extra = check_pe(head)
        if ext not in EXE:
            score, why = score + 30, why + ["File chạy giả dạng đuôi khác"]
    elif ext in SCRIPT:
        enc = "utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
        text = head.decode(enc, errors="ignore").lower()
        for label, pats, pts in SCRIPT_RULES:
            if all(re.search(p, text) for p in pats):
                score, why = score + pts, why + [label]
    elif ext == ".apk":
        try:
            extra = check_apk(path)
        except (zipfile.BadZipFile, KeyError, RuntimeError, NotImplementedError):
            extra = (40, ["APK lỗi hoặc cố tình làm hỏng"])
    score, why = score + extra[0], why + extra[1]
    if ext in EXE + SCRIPT and "\\appdata\\local\\temp\\" in low:
        score, why = score + 15, why + ["Chạy từ thư mục Temp"]
    return min(score, 100), why

def level(score):
    return "NGUY HIỂM" if score >= 70 else "Nghi ngờ" if score >= 40 else "Thông tin"

# ---------------- SPYWARE (Windows) ----------------
def run(cmd):
    return subprocess.run(cmd, capture_output=True, timeout=60,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.decode("utf-8", "ignore")

def inspect(label, path, detail, report):
    score, why = 0, []
    if path and os.path.isfile(path):
        try:
            score, why = scan_file(path)
        except OSError:
            why = ["Không đọc được file"]
    low = (path + " " + detail).lower()
    if "\\temp\\" in low or "\\users\\public\\" in low:
        score, why = score + 30, why + ["Vị trí đáng ngờ"]
    if re.search(r"powershell|wscript|mshta|cscript", detail.lower()):
        score, why = score + 30, why + ["Khởi chạy qua trình script"]
    report(min(score, 100), path, f"{label}: {'; '.join(why) or detail}")

def spyware_check(report):
    if os.name != "nt":
        return report(0, "", "Kiểm tra spyware chỉ hỗ trợ Windows")
    import winreg
    key = r"Software\Microsoft\Windows\CurrentVersion"
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for sub in ("Run", "RunOnce"):
            try:
                with winreg.OpenKey(root, key + "\\" + sub) as k:
                    for i in range(winreg.QueryInfoKey(k)[1]):
                        name, val, _ = winreg.EnumValue(k, i)
                        cmd = os.path.expandvars(str(val))
                        m = re.match(r'\s*"([^"]+)"|\s*(.*?\.(exe|bat|cmd|vbs|js|ps1|scr))', cmd, re.I)
                        inspect("Tự khởi động " + name, (m.group(1) or m.group(2)) if m else "", cmd, report)
            except OSError:
                pass
    startup = os.path.join(os.getenv("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")
    if os.path.isdir(startup):
        for f in os.listdir(startup):
            if f.lower() != "desktop.ini":
                inspect("Thư mục Startup", os.path.join(startup, f), f, report)
    try:  # tiến trình đang kết nối ra ngoài
        conns = {}
        for line in run(["netstat", "-ano"]).splitlines():
            p = line.split()
            if len(p) == 5 and p[0] == "TCP" and not p[2].startswith(("0.0.0.0", "127.", "[::")):
                conns.setdefault(int(p[4]), set()).add(p[2])
        data = json.loads(run(["powershell", "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-CimInstance Win32_Process | "
            "Select ProcessId,Name,ExecutablePath | ConvertTo-Json"]))
        for pr in data if isinstance(data, list) else [data]:
            if pr["ProcessId"] in conns:
                inspect(f"Kết nối mạng {pr['Name']} (PID {pr['ProcessId']})", pr["ExecutablePath"] or "",
                        ", ".join(sorted(conns[pr["ProcessId"]])[:3]), report)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        report(0, "", f"Không kiểm tra được tiến trình: {e}")
    hosts = os.path.join(os.getenv("SystemRoot", r"C:\Windows"), r"System32\drivers\etc\hosts")
    try:
        with open(hosts, errors="ignore") as f:
            for line in f:
                p = line.split("#")[0].split()
                if len(p) >= 2 and p[1] != "localhost":
                    bad = re.search(r"microsoft|windowsupdate|google|facebook|bank|virustotal|bkav|kaspersky", p[1], re.I)
                    report(50 if bad else 0, "", "File hosts chuyển hướng: " + " ".join(p))
    except OSError:
        pass

# ---------------- CÁCH LY ----------------
def q_load():
    try:
        with open(QINDEX, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def q_save(idx):
    with open(QINDEX, "w", encoding="utf-8") as f:
        json.dump(idx, f, ensure_ascii=False, indent=1)

def quarantine(path):
    os.makedirs(QDIR, exist_ok=True)
    qid, idx = uuid.uuid4().hex, q_load()
    with open(path, "rb") as f:
        data = f.read()
    with open(os.path.join(QDIR, qid), "wb") as f:
        f.write(data.translate(XOR))
    idx[qid] = path
    q_save(idx)
    os.remove(path)

def q_restore(qid):
    idx = q_load()
    if os.path.exists(idx[qid]):
        raise OSError("Đã có file cùng tên ở vị trí cũ")
    with open(os.path.join(QDIR, qid), "rb") as f:
        data = f.read().translate(XOR)
    with open(idx[qid], "wb") as f:
        f.write(data)
    q_delete(qid)

def q_delete(qid):
    idx = q_load()
    os.remove(os.path.join(QDIR, qid))
    del idx[qid]
    q_save(idx)

# ---------------- GIAO DIỆN ----------------
class App:
    def __init__(self, root):
        self.root, self.q, self.items = root, queue.Queue(), {}
        self.busy, self.cancel, self.guard = False, threading.Event(), None
        root.title("Mini Antivirus")
        root.geometry("950x500")
        bar = ttk.Frame(root, padding=8)
        bar.pack(fill="x")
        for text, cmd in [("Quét file", self.pick_file), ("Quét thư mục", self.pick_dir),
                          ("Kiểm tra spyware", lambda: self.start(spyware_check)),
                          ("Dừng quét", self.cancel.set), ("Cách ly mục chọn", self.isolate),
                          ("Kho cách ly", self.vault)]:
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=2)
        self.guard_var = tk.BooleanVar()
        ttk.Checkbutton(bar, text="Canh thư mục Downloads", variable=self.guard_var,
                        command=self.toggle_guard).pack(side="left", padx=8)
        self.tree = ttk.Treeview(root, columns=("lv", "score", "path", "why"), show="headings")
        for col, title, w in [("lv", "Mức độ", 90), ("score", "Điểm", 50), ("path", "Đối tượng", 370), ("why", "Lý do", 420)]:
            self.tree.heading(col, text=title)
            self.tree.column(col, width=w)
        self.tree.tag_configure("NGUY HIỂM", foreground="#b00020")
        self.tree.tag_configure("Nghi ngờ", foreground="#9a5b00")
        self.tree.pack(fill="both", expand=True, padx=8)
        self.status = ttk.Label(root, text="Sẵn sàng", padding=8)
        self.status.pack(fill="x")
        self.poll()

    def report(self, score, path, why):
        self.q.put(("hit", score, path, why))

    def poll(self):
        for _ in range(200):
            if self.q.empty():
                break
            msg = self.q.get()
            if msg[0] == "status":
                self.status["text"] = msg[1]
                continue
            score, path, why = msg[1:]
            lv = level(score)
            iid = self.tree.insert("", "end", values=(lv, score, path, why), tags=(lv,))
            self.items[iid] = path
        self.root.after(100 if self.busy or not self.q.empty() else 500, self.poll)  # rảnh thì ngủ lâu hơn

    def start(self, job):
        if self.busy:
            return messagebox.showinfo("Đang bận", "Hãy đợi lượt quét hiện tại xong.")
        self.busy = True
        self.cancel.clear()
        self.tree.delete(*self.tree.get_children())
        self.items.clear()
        def work():
            try:
                self.q.put(("status", "Đang quét..."))
                job(self.report)
                self.q.put(("status", "Đã dừng" if self.cancel.is_set() else self.summary))
            except Exception as e:
                self.q.put(("status", f"Lỗi: {e}"))
            finally:
                self.busy = False
        self.summary = "Quét xong. Không có dòng cảnh báo nghĩa là chưa phát hiện gì."
        threading.Thread(target=work, daemon=True).start()

    def scan_paths(self, paths, report):
        total = found = errors = locked = 0
        for p in paths:
            if self.cancel.is_set():
                break
            if os.path.abspath(p) == os.path.abspath(__file__) or os.path.abspath(p).startswith(QDIR + os.sep):
                continue
            try:
                score, why = scan_file(p)
                total += 1
                if score >= 40:
                    found += 1
                    report(score, p, "; ".join(why))
            except PermissionError:  # file hệ thống bị khóa: bỏ qua, quét tiếp
                locked += 1
            except Exception:
                errors += 1
            self.q.put(("status", f"Đã quét {total}: {p[-90:]}"))
        self.summary = f"Xong: {total} file, {found} cảnh báo, {locked} file bị khóa, {errors} file lỗi"

    def pick_file(self):
        p = filedialog.askopenfilename()
        if p:
            p = os.path.normpath(p)
            self.start(lambda r: self.scan_paths([p], r))

    def pick_dir(self):
        d = filedialog.askdirectory()
        if d:
            files = (os.path.join(r, f) for r, _, fs in os.walk(os.path.normpath(d)) for f in fs)
            self.start(lambda r: self.scan_paths(files, r))

    def toggle_guard(self):
        if self.guard:
            self.guard.set()
            self.guard = None
        if self.guard_var.get():
            self.guard = threading.Event()
            threading.Thread(target=self.watch, args=(self.guard,), daemon=True).start()

    def watch(self, stop):
        folder = os.path.join(os.path.expanduser("~"), "Downloads")
        def snapshot():
            out = {}
            try:
                for e in os.scandir(folder):
                    if e.is_file():
                        out[e.path] = (e.stat().st_mtime, e.stat().st_size)
            except OSError:
                pass
            return out
        seen = snapshot()
        while not stop.wait(3):
            now = snapshot()
            for p, sig in list(now.items()):
                if seen.get(p) != sig:
                    try:
                        score, why = scan_file(p)
                        self.q.put(("status", f"Đã kiểm tra file mới: {os.path.basename(p)}"))
                        if score >= 40:
                            self.report(score, p, "; ".join(why))
                            self.root.bell()
                    except OSError:
                        del now[p]  # đang tải, thử lại sau
            seen = now

    def isolate(self):
        for iid in self.tree.selection():
            p = self.items.get(iid)
            if p and os.path.isfile(p) and messagebox.askyesno("Cách ly", f"Cách ly file này?\n{p}"):
                try:
                    quarantine(p)
                    self.tree.delete(iid)
                except OSError as e:
                    messagebox.showerror("Không cách ly được", str(e))

    def vault(self):
        win = tk.Toplevel(self.root)
        win.title("Kho cách ly")
        box = tk.Listbox(win, width=100)
        box.pack(fill="both", expand=True, padx=8, pady=8)
        ids = list(q_load())
        for i in ids:
            box.insert("end", q_load()[i])
        def act(fn):
            if box.curselection():
                i = box.curselection()[0]
                if messagebox.askyesno("Xác nhận", "Thực hiện với file đã chọn?", parent=win):
                    try:
                        fn(ids.pop(i))
                        box.delete(i)
                    except (OSError, KeyError) as e:
                        messagebox.showerror("Lỗi", str(e), parent=win)
                        win.destroy()
        ttk.Button(win, text="Khôi phục", command=lambda: act(q_restore)).pack(side="left", padx=8, pady=8)
        ttk.Button(win, text="Xóa vĩnh viễn", command=lambda: act(q_delete)).pack(side="left")

if __name__ == "__main__":
    try:
        import shield  # bản đầy đủ
        shield.main()
    except ImportError as e:  # thiếu shield.py hoặc thư viện: chạy bản còn lại
        try:
            import procscan
            procscan.main()
        except ImportError:
            root = tk.Tk()
            App(root)
            messagebox.showwarning("Mini Antivirus", f"Đang chạy bản rút gọn, thiếu: {e}")
            root.mainloop()
