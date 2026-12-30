"""Bảo vệ thời gian thực cho Mini Antivirus (Windows).
Cài:  pip install psutil watchdog
Chạy: python protection.py   (đặt cùng thư mục với mini_antivirus.py)
"""
import ctypes, hashlib, os, queue, re, threading, time, winreg
import tkinter as tk
from collections import deque
from tkinter import ttk, filedialog, messagebox
import psutil
from watchdog.observers import Observer
import mini_antivirus as av

HOME = os.path.expanduser("~")
TRUSTED = tuple(os.getenv(v, d).lower() + os.sep for v, d in (
    ("SystemRoot", r"C:\Windows"), ("ProgramFiles", r"C:\Program Files"),
    ("ProgramFiles(x86)", r"C:\Program Files (x86)")))
DATA_DIRS = [os.path.join(HOME, d) for d in ("Documents", "Desktop", "Pictures")]
WATCH = DATA_DIRS + [os.path.join(HOME, "Downloads"), os.getenv("TEMP", ""),
                     os.path.join(os.getenv("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")]
COMMON_EXT = set(".doc .docx .xls .xlsx .ppt .pptx .pdf .txt .jpg .jpeg .png .mp3 .mp4 .zip .tmp .bak .old".split())
RUNKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "acrobat.exe"}
CRITICAL = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
            "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "searchindexer.exe", "msmpeng.exe"}
CMD_RULES = [
    ("Xóa bản sao lưu/khôi phục (ransomware)",
     [r"(vssadmin|wbadmin)(\.exe)?\"?\s+delete|shadowcopy\s+delete|bcdedit.*recoveryenabled\s+no"], 75),
    ("Chạy mã trực tiếp từ mạng", [r"(mshta|regsvr32).*https?://"], 70),
    ("certutil tải file", [r"certutil.*-urlcache"], 50),
]
ALLOW = os.path.join(av.BASE, "allow.txt")
OWN = {os.path.normcase(os.path.abspath(p)) for p in (av.__file__, __file__)}

CANARY = b"PK\x03\x04" + b"Mini Antivirus: file moi, dung sua hoac xoa.\n" * 100

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()

def autoruns():
    out = {}
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(root, RUNKEY) as k:
                for i in range(winreg.QueryInfoKey(k)[1]):
                    name, val, _ = winreg.EnumValue(k, i)
                    out[root, name] = str(val)
        except OSError:
            pass
    return out

def write_snapshot():
    out = {}
    for p in psutil.process_iter():
        try:
            io = p.io_counters()
            out[p.pid] = (io.write_count, io.write_bytes)
        except psutil.Error:
            pass
    return out

def kill_tree(p):
    for c in p.children(recursive=True) + [p]:
        try:
            c.kill()
        except psutil.NoSuchProcess:
            pass

class ProtectedApp(av.App):
    delegated = False  # True khi dịch vụ nền đã lo chặn hành vi

    def __init__(self, root):
        super().__init__(root)
        self.asks, self.pending, self.cache = queue.Queue(), {}, {}
        self.changes, self.canaries, self.io_old = deque(), {}, {}
        self.data_dirs, self.renames = list(DATA_DIRS), deque()
        self.observer, self.last_alarm, self.lock, self.retries = None, 0, threading.Lock(), {}
        try:
            with open(ALLOW) as f:
                self.allow = set(f.read().split())
        except OSError:
            self.allow = set()
        bar = root.winfo_children()[0]
        for w in bar.winfo_children():
            if isinstance(w, ttk.Checkbutton):
                w["text"] = "Bảo vệ thời gian thực"
        ttk.Button(bar, text="Chặn file...", command=self.block_file).pack(side="left")
        restore = av.q_restore
        def restore_and_allow(qid):  # khôi phục thì không cách ly lại nữa
            with open(os.path.join(av.QDIR, qid), "rb") as f:
                self.allow.add(hashlib.sha256(f.read().translate(av.XOR)).hexdigest())
            self.save_allow()
            restore(qid)
        av.q_restore = restore_and_allow
        self.guard_var.set(True)
        self.toggle_guard()
        self.poll_asks()

    # ---------- tiện ích ----------
    def save_allow(self):
        with open(ALLOW, "w") as f:
            f.write("\n".join(self.allow))
        self.cache.clear()

    def scan(self, path):
        st = os.stat(path)
        key = (path, st.st_mtime_ns, st.st_size)
        result = self.cache.get(key)
        if result is None:
            result = av.scan_file(path)
            if result[0] >= 40 and sha256(path) in self.allow:
                result = (0, [])
            if len(self.cache) > 2000:
                self.cache.clear()
            self.cache[key] = result
        return result

    def log(self, score, path, msg):
        self.report(min(score, 100), path, msg)
        try:
            log_path = os.path.join(av.BASE, "protection.log")
            if os.path.exists(log_path) and os.path.getsize(log_path) > 5 << 19:  # 2,5 MB x 2 bản
                os.replace(log_path, log_path + ".old")
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{score}] {path} | {msg}\n")
        except OSError:
            pass

    def block_path(self, path, msg):
        if path.lower().startswith(TRUSTED) or os.path.normcase(path) in OWN:
            return self.log(80, path, f"Cần tự kiểm tra: {msg}")
        try:
            with self.lock:
                av.quarantine(path)
            self.log(100, path, f"ĐÃ CHẶN và cách ly: {msg}")
            self.asks.put((f"Đã chặn và cách ly file:\n{path}\n\n{msg}", None, None))
        except OSError as e:
            self.log(80, path, f"Không cách ly được ({e}): {msg}")

    def block_file(self):
        p = os.path.normpath(filedialog.askopenfilename() or "")
        if not os.path.isfile(p):
            return
        if p.lower().startswith(TRUSTED[0]):
            return messagebox.showwarning("Từ chối", "Không chặn file hệ thống Windows.")
        if messagebox.askyesno("Chặn file", f"Cách ly và chặn file này?\n{p}"):
            try:
                h = sha256(p)
                with open(os.path.join(av.BASE, "hashes.txt"), "a", encoding="utf-8") as f:
                    f.write(f"\n{h},Người dùng chặn")
                av.HASHES[h] = "Người dùng chặn"
                self.allow.discard(h)
                self.save_allow()
                self.block_path(p, "Theo yêu cầu người dùng")
            except OSError as e:
                messagebox.showerror("Lỗi", str(e))

    def poll_asks(self):
        if not self.asks.empty():
            text, yes, no = self.asks.get()
            self.root.deiconify()
            self.root.lift()
            self.root.bell()
            try:
                if yes is None:
                    messagebox.showwarning("Cảnh báo bảo mật", text)
                else:
                    action = yes if messagebox.askyesno("Cảnh báo bảo mật", text) else no
                    if action:
                        action()
            except (OSError, psutil.Error) as e:
                messagebox.showerror("Không thực hiện được", str(e))
        self.root.after(200, self.poll_asks)

    # ---------- bật/tắt ----------
    def toggle_guard(self):
        if self.guard:
            self.guard.set()
            self.observer.stop()
            self.guard = None
        if not self.guard_var.get():
            self.status["text"] = "Đã TẮT bảo vệ thời gian thực"
            return
        self.guard = threading.Event()
        self.pending.clear()
        self.plant_canaries(DATA_DIRS)
        self.io_old = write_snapshot()
        self.observer = Observer()
        self.observer.start()
        for d in WATCH:
            if os.path.isdir(d):
                try:
                    self.observer.schedule(self, d, recursive=True)
                except OSError:  # gồm PermissionError
                    self.log(0, d, "Không giám sát được thư mục này")
        for job in (self.file_worker, self.process_worker):
            threading.Thread(target=job, args=(self.guard,), daemon=True).start()
        self.status["text"] = "Đang bảo vệ thời gian thực"

    def plant_canaries(self, dirs):
        for d in dirs:  # file mồi: 1 file ẩn đầu bảng chữ cái, 1 file hiện cuối bảng
            for name, hidden in (("!0_canary_antivirus.docx", True), ("zzz_backup.xlsx", False)):
                c = os.path.join(d, name)
                try:
                    if not os.path.exists(c):
                        with open(c, "wb") as f:
                            f.write(CANARY)
                        if hidden:
                            ctypes.windll.kernel32.SetFileAttributesW(c, 2)
                    with open(c, "rb") as f:
                        data = f.read()
                    if hidden or data == CANARY:  # không lấy file trùng tên của người dùng làm mồi
                        self.canaries[os.path.normcase(c)] = data
                    else:
                        self.log(0, c, "File trùng tên mồi có nội dung khác, không dùng làm mồi")
                except OSError:
                    pass

    def check_rename(self, old, new, now):
        """Ransomware thường đổi cả loạt file sang cùng một đuôi lạ: bắt sau 10 file thay vì 40."""
        ext = os.path.splitext(new)[1].lower()
        if not ext or ext in COMMON_EXT or ext == os.path.splitext(old)[1].lower():
            return
        self.renames.append((now, ext))
        while now - self.renames[0][0] > 10:
            self.renames.popleft()
        if sum(x == ext for _, x in self.renames) >= 10:
            self.renames.clear()
            self.alarm(f"Hàng loạt file bị đổi sang đuôi {ext}")

    # ---------- bảo vệ file ----------
    def dispatch(self, e):  # watchdog gọi hàm này cho mọi sự kiện file
        if e.is_directory or e.event_type not in ("created", "modified", "moved", "deleted"):
            return
        src = os.path.normcase(e.src_path)
        path = getattr(e, "dest_path", "") or e.src_path
        if src in self.canaries:
            try:
                with open(e.src_path, "rb") as f:
                    intact = f.read() == self.canaries[src]
            except FileNotFoundError:
                intact = False
            except OSError:
                intact = True
            if not intact:
                self.alarm("File mồi bị sửa/xóa")
            return
        now = time.time()
        in_data = any(path.startswith(d + os.sep) for d in self.data_dirs)
        if in_data and e.event_type == "moved":
            self.check_rename(e.src_path, path, now)
        if e.event_type != "created" and in_data:
            self.changes.append((now, path))
            while now - self.changes[0][0] > 10:
                self.changes.popleft()
            if len({p for _, p in self.changes}) > 40:
                self.changes.clear()
                self.alarm("Hàng loạt file bị thay đổi")
        if e.event_type != "deleted" and self.enabled("files"):
            self.pending[path] = now + 1  # đợi file ghi xong

    def file_worker(self, stop):
        while not stop.wait(0.3):
            for path, due in list(self.pending.items()):
                if time.time() < due:
                    continue
                self.pending.pop(path, None)
                low = path.lower()
                if os.path.normcase(path) in OWN or path.startswith(av.QDIR) or not os.path.isfile(path):
                    continue
                if "\\temp\\" in low and not low.endswith(av.EXE + av.SCRIPT):
                    continue
                try:
                    score, why = self.scan(path)
                    if score >= 70:
                        self.block_path(path, "; ".join(why))
                    elif score >= 40:
                        self.log(score, path, "; ".join(why))
                except PermissionError:  # file bị khóa: thử tối đa 5 lần rồi bỏ qua
                    self.retries[path] = n = self.retries.get(path, 0) + 1
                    if n < 5:
                        self.pending[path] = time.time() + 2
                    else:
                        del self.retries[path]
                        self.log(0, path, "File bị hệ thống khóa, đã bỏ qua")
                except Exception as e:
                    self.log(0, path, f"Không quét được: {e}")

    # ---------- chặn hành vi ----------
    def suspend_ask(self, p, msg):
        try:
            exe, label = p.exe(), f"{p.name()} (PID {p.pid})"
            p.suspend()
        except psutil.Error as e:
            return self.log(80, "", f"{msg}; không tạm dừng được: {e}")
        self.log(60, exe, f"{msg}; đã tạm dừng {label}")
        self.asks.put((f"{msg}\n\n{label}\n{exe}\n\nĐã tạm dừng tiến trình. Kết thúc nó?",
                       lambda: kill_tree(p), p.resume))

    def enabled(self, feature):
        return True

    def trusted_writer(self, p):
        """App trong Windows/Program Files, trừ trình thông dịch mà ransomware hay mượn."""
        interpreters = SHELLS | {"python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe"}
        return p.name().lower() not in interpreters and p.exe().lower().startswith(TRUSTED)

    def alarm(self, reason):
        if not self.enabled("ransom") or time.time() - self.last_alarm < 30:
            return
        self.last_alarm = time.time()
        best, most = None, 0
        for pid, (count, size) in write_snapshot().items():
            old_count, old_size = self.io_old.get(pid, (0, 0))
            d_count, d_size = count - old_count, size - old_size
            weight = d_count + (d_size >> 16)  # mỗi 64 KB tính thêm như 1 lần ghi
            if (d_count > 20 or d_size > 1 << 17) and weight > most and pid != os.getpid():
                try:
                    p = psutil.Process(pid)
                    if p.name().lower() not in CRITICAL and not self.trusted_writer(p):
                        best, most = p, weight
                except psutil.Error:
                    pass
        msg = f"Nghi ransomware: {reason}"
        if best:
            self.suspend_ask(best, msg)
        else:
            self.log(80, "", msg)
            self.asks.put((msg + "\nChưa xác định được tiến trình, hãy kiểm tra ngay.", None, None))

    def sigma_check(self, p):
        return 0, []

    def check_process(self, pid):
        if self.delegated:
            return
        try:
            p = psutil.Process(pid)
            name, exe, args = p.name().lower(), p.exe(), p.cmdline()
            parent = p.parent()
            parent = parent.name().lower() if parent else ""
        except (psutil.Error, OSError):
            return
        cmd, score, why, bad = " ".join(args).lower(), 0, [], []
        for label, pats, pts in CMD_RULES + (av.SCRIPT_RULES if name in SHELLS else []):
            if all(re.search(x, cmd) for x in pats):
                score, why = score + pts, why + [label]
        if parent in OFFICE and name in SHELLS:
            score, why = score + 60, why + [f"{parent} mở trình lệnh"]
        behavior = score  # điểm từ hành vi thật (dòng lệnh, Office mở shell)
        trusted = exe.lower().startswith(TRUSTED)
        scripts = [a for a in args[1:] if a.lower().endswith(av.SCRIPT)] if name in SHELLS else []
        for path in ([] if trusted else [exe]) + scripts:
            try:
                s, w = self.scan(path)
            except OSError:
                continue
            score, why = score + s, why + w
            if s >= (100 if path == exe else 70):  # exe: chỉ hash độc mới đủ để xóa
                bad.append(path)
        extra, sigma_why = self.sigma_check(p)  # tính riêng: luật Sigma không bao giờ tự kill
        why += sigma_why
        if pid == os.getpid():
            return
        msg = "; ".join(why)
        if max(score, extra) < 40:
            if sigma_why:
                self.log(extra, exe, msg)
            return
        if name in CRITICAL and trusted:
            return self.log(max(score, extra), exe, msg)
        # Chỉ đoán qua cấu trúc file (không hash độc, không hành vi): đóng băng rồi hỏi, không kill/xóa
        if score < 70 or (behavior < 70 and not bad and not scripts):
            return self.suspend_ask(p, msg)
        try:
            kill_tree(p)
            self.log(100, exe, f"ĐÃ CHẶN tiến trình {name}: {msg}")
            self.asks.put((f"Đã chặn tiến trình {name}\n\n{msg}", None, None))
        except psutil.Error:
            self.log(score, exe, f"Không chặn được {name} (đã thoát hoặc cần quyền Admin): {msg}")
        time.sleep(0.5)
        for path in bad:
            self.block_path(path, msg)

    def new_autorun(self, key, val):
        root, name = key
        def remove():
            with winreg.OpenKey(root, RUNKEY, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
        self.log(50, "", f"Mục tự khởi động mới: {name} = {val}")
        self.asks.put((f"Có mục tự khởi động mới:\n{name}\n{val}\n\nXóa mục này?", remove, None))

    def process_worker(self, stop):
        seen, runs, io_new, tick = set(psutil.pids()), autoruns(), write_snapshot(), 0
        while not stop.wait(0.3):
            try:
                now = set(psutil.pids())
                for pid in now - seen:
                    if self.enabled("behavior"):
                        self.check_process(pid)
                seen, tick = now, tick + 1
                if tick % 10 == 0:
                    self.io_old, io_new = io_new, write_snapshot()
                    current = autoruns()
                    for key, val in current.items():
                        if runs.get(key) != val and self.enabled("behavior"):
                            self.new_autorun(key, val)
                    runs = current
            except Exception as e:
                self.log(0, "", f"Lỗi giám sát tiến trình: {e}")

if __name__ == "__main__":
    root = tk.Tk()
    ProtectedApp(root)
    root.mainloop()
