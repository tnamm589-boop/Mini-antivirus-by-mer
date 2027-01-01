"""Bộ máy bảo vệ không giao diện cho Windows Service (quyền SYSTEM, Session 0).
Dùng lại logic của app; chỗ nào cần hỏi người dùng thì ghi sự kiện để app giao diện hỏi.
"""
import json, os, threading, time, winreg
from collections import deque
import psutil
from watchdog.observers import Observer
import mini_antivirus as av
import sigma
import subprocess
from codescan import code_can
import shield
import guard
import protection
import procscan
import defense

PROFILES = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
SYSTEM_USERS = {"NT AUTHORITY\\SYSTEM", "NT AUTHORITY\\LOCAL SERVICE", "NT AUTHORITY\\NETWORK SERVICE"}

def user_folders():
    """Thư mục cần canh của MỌI người dùng (trong service, "~" là hồ sơ của SYSTEM)."""
    homes = [os.getenv("PUBLIC", r"C:\Users\Public")]
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PROFILES, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
        for i in range(winreg.QueryInfoKey(k)[0]):
            sid = winreg.EnumKey(k, i)
            if sid.startswith(("S-1-5-21-", "S-1-12-1-")):  # tài khoản thường và Azure AD
                with winreg.OpenKey(k, sid) as profile:
                    homes.append(os.path.expandvars(winreg.QueryValueEx(profile, "ProfileImagePath")[0]))
    subs = ("Downloads", "Desktop", "Documents", "Pictures", "Music", "Videos", r"OneDrive\Desktop", r"OneDrive\Documents", r"OneDrive\Pictures",
            r"AppData\Local\Temp", r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")
    return [d for home in homes for sub in subs if os.path.isdir(d := os.path.join(home, sub))]

def from_antivirus(p):
    """Lệnh do chính app Mini Antivirus chạy (PowerShell kiểm tra định kỳ...) thì bỏ qua."""
    base = os.path.normcase(av.BASE) + os.sep
    for parent in p.parents():
        try:
            args, exe = parent.cmdline(), parent.exe()
            if os.path.normcase(exe).startswith(base):  # bản đóng gói .exe
                return True
            if len(args) > 1 and exe.lower().startswith(protection.TRUSTED):  # python.exe chạy script của app
                script = os.path.normpath(os.path.join(parent.cwd(), args[1]))
                if os.path.normcase(script).startswith(base):
                    return True
        except (psutil.Error, OSError):
            continue
    return False

class ServiceDefense(defense.Defense):
    def start(self):  # không có phím khẩn cấp: Session 0 không nhận bàn phím của người dùng
        threading.Thread(target=self.loop, daemon=True).start()

    def ask_layout(self, n, old, new, why):
        """Không có ai để hỏi: không tự ghi lên đĩa, và luôn giữ bản cũ ra file."""
        os.makedirs(av.QDIR, exist_ok=True)
        backup = os.path.join(av.QDIR, f"mbr_disk{n}_{int(time.time())}.old.bin")
        with open(backup, "wb") as f:
            f.write(old)
        data, boot = new[:defense.span(new)], old[:440] != new[:440]
        if not boot:  # chỉ đổi bảng phân vùng (chia ổ, Windows Update): nhận làm bản chuẩn
            defense.save_base(n, data)
        self.disks[n] = data
        warn = " MÃ KHỞI ĐỘNG bị đổi, hãy kiểm tra máy!" if boot else ""
        self.app.log(90 if boot else 60, "", f"Ổ {n}: {why}.{warn} Bản cũ: {backup}")

    def freeze(self, procs, reason, gdi=False):
        frozen = []
        for p in procs:
            try:
                if p.pid not in self.held:
                    item = [p.pid, p.create_time()]
                    p.suspend()
                    self.held.add(p.pid)
                    frozen.append(item)
            except psutil.Error:
                pass
        self.app.log(100, "", f"{reason}; đã đóng băng {len(frozen)} tiến trình", frozen=frozen)
        return len(frozen)

def deny_run(path, deny=True):
    args = ["/deny", "*S-1-1-0:(X)"] if deny else ["/remove:d", "*S-1-1-0"]
    try:
        return subprocess.run(["icacls", path, *args], capture_output=True,
                              creationflags=subprocess.CREATE_NO_WINDOW).returncode == 0
    except OSError:
        return False

class Engine(shield.ShieldApp):
    """ShieldApp không cửa sổ: CỐ Ý không gọi __init__ của lớp cha."""
    def __init__(self):
        self.cache, self.allow, self.pending, self.retries, self.canaries = {}, set(), {}, {}, {}
        self.changes, self.checked, self.watched_dirs = deque(), set(), set()
        self.lock, self.write_lock = threading.Lock(), threading.Lock()
        self.asks, self.icon, self.uninstalling = self, None, False
        self.guard = threading.Event()  # set() là lệnh dừng
        self.reported, self.last_alarm, self.io_old = set(), 0, {}  # các hàm kế thừa cần tới
        self.data_dirs, self.renames = [], deque()
        self.freeze_lock, self.frozen_once = threading.Lock(), set()
        self.observer = Observer()
        self.defense = ServiceDefense(self)

    def start_protection(self):  # không đặt tên start: App đã có start() để quét
        procscan.enable_debug_privilege()
        self.observer.start()
        self.reload()
        self.defense.start()
        for job in (self.file_worker, self.process_loop):
            threading.Thread(target=job, args=(self.guard,), daemon=True).start()
        threading.Thread(target=self.sysmon_loop, daemon=True).start()
        threading.Thread(target=self.sweep, daemon=True).start()
        self.log(0, "", "Dịch vụ bảo vệ đã khởi động")

    def dispatch(self, event):  # sự kiện file
        if shield.SETTINGS["realtime"]:
            if event.event_type in ("created", "moved") and not event.is_directory:
                self.lock_new(getattr(event, "dest_path", "") or event.src_path)
            super().dispatch(event)

    def lock_new(self, path):
        """Cấm chạy file .exe mới NGAY khi nó xuất hiện, trước khi kịp được bấm."""
        low = path.lower()
        if (self.enabled("lock") and low.endswith((".exe", ".scr", ".com", ".pif")) and "\\temp\\" not in low
                and not low.startswith(protection.TRUSTED) and deny_run(path)):
            threading.Thread(target=self.review, args=(path,), daemon=True).start()

    def review(self, path):
        time.sleep(1)  # chờ chép xong rồi mới kiểm chữ ký
        if self.is_safe(path):
            deny_run(path, False)
        else:
            self.log(50, path, "File mới chưa có chữ ký: đã khóa, chưa chạy được", locked=path)

    def sweep(self):
        """Soi phần mềm đã chạy sẵn khi service khởi động (vòng dò chỉ thấy tiến trình mở sau)."""
        for pid in psutil.pids():
            if self.guard.is_set() or not shield.SETTINGS["realtime"]:
                return
            try:
                self.check_process(pid)
                self.check_code(pid)
            except Exception as e:
                self.log(0, "", f"Lỗi soi PID {pid}: {e}")

    def check_code(self, pid):
        """Soi hàm trong file của phần mềm lạ: không thuộc Windows/Program Files, không chữ ký."""
        try:
            p = psutil.Process(pid)
            exe = self.defense.untrusted(p)
            if not exe or not self.enabled("behavior") or from_antivirus(p) or shield.installer_child(p):
                return
            score, can = code_can(exe)
        except (psutil.Error, OSError):
            return
        if score >= 60:
            self.suspend_ask(p, "Mã trong file có thể: " + ", ".join(can))
        elif score >= 40:
            self.log(score, exe, "Mã trong file có thể: " + ", ".join(can))

    def sysmon_loop(self):
        live = False
        while not self.guard.is_set():
            for xml in guard.events("Microsoft-Windows-Sysmon/Operational", "*[System[EventID=1]]"):
                if not live:
                    live = True
                    self.log(0, "", "Sysmon: đang nhận sự kiện tiến trình")
                try:
                    self.on_sysmon(sigma.sysmon_event(xml))
                except Exception as e:  # một sự kiện lỗi không được làm chết luồng
                    self.log(0, "", f"Sysmon: lỗi xử lý sự kiện: {e}")
            self.guard.wait(60)  # chưa có Sysmon: thử lại sau

    def on_sysmon(self, event):
        image, pid = event["Image"], int(event["ProcessId"] or 0)
        base = os.path.normcase(av.BASE) + os.sep
        if (not self.enabled("sigma") or os.path.normcase(event["ParentImage"]).startswith(base)
                or not self.first_sigma_look(pid)):
            return
        try:
            p = psutil.Process(pid)
            if os.path.normcase(p.exe()) != os.path.normcase(image):  # PID đã bị tiến trình khác dùng lại
                p = None
            elif from_antivirus(p) or shield.installer_child(p):
                return
        except psutil.Error:
            p = None
        score, why = sigma.match(event)
        if not why:
            return
        msg = "; ".join(why)
        critical = p and p.name().lower() in protection.CRITICAL and image.lower().startswith(protection.TRUSTED)
        if p and score >= 40 and not critical:
            return self.suspend_ask(p, msg)
        self.log(score, image, f"{msg}{'' if p else ' (đã thoát, không kịp chặn)'}: {event['CommandLine'][:300]}")

    def stop(self):
        self.uninstalling = True  # dừng vòng lặp của lớp chống phá hoại
        self.guard.set()
        self.observer.stop()

    def reload(self):  # cài đặt và loại trừ do app giao diện ghi vào HKLM
        settings, excluded = shield.load_settings(), shield.load_exclusions()
        if (settings, excluded) != (shield.SETTINGS, shield.EXCLUDED):
            shield.SETTINGS.update(settings)
            shield.EXCLUDED = excluded
            guard.CACHE.clear()
            self.cache.clear()
        self.allow = {e[7:] for e in excluded if e.startswith("sha256:")}
        try:
            new = set(user_folders()) - self.watched_dirs  # gồm cả người dùng mới tạo
            docs = [d for d in new if os.path.basename(d) in ("Documents", "Desktop", "Pictures")]
            if self.enabled("ransom"):
                shared = os.path.join(os.getenv("PUBLIC", r"C:\Users\Public"), "Desktop")  # hiện trên mọi Desktop
                self.plant_canaries([d for d in docs if d != shared])  # đặt mồi trước khi canh để khỏi tự báo
            self.data_dirs += docs
            for d in new:
                self.observer.schedule(self, d, recursive=True)
                self.watched_dirs.add(d)
        except OSError as e:
            self.log(0, "", f"Không giám sát được thư mục: {e}")

    def enabled(self, feature):  # GDI cần màn hình của người dùng nên để app giao diện lo
        return feature != "gdi" and shield.SETTINGS["realtime"] and shield.SETTINGS[feature]

    def log(self, score, path, msg, **extra):
        line = json.dumps({"t": time.time(), "score": min(score, 100), "path": path, "msg": msg, **extra})
        with self.write_lock:
            try:
                if os.path.getsize(shield.EVENTS) > 1 << 20:
                    os.replace(shield.EVENTS, shield.EVENTS + ".old")
            except OSError:
                pass  # chưa có file, hoặc app đang đọc: lần sau xoay
            try:
                with open(shield.EVENTS, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass

    def put(self, item):  # thay cho hộp thoại: sự kiện đã được ghi bằng log()
        pass

    def toast(self, msg):
        pass

    def suspend_ask(self, p, msg):
        try:
            if p.username() in SYSTEM_USERS:  # đóng băng dịch vụ hệ thống dễ làm hỏng máy
                return self.log(60, p.exe(), f"{msg} (PID {p.pid}), cần tự kiểm tra")
            item, exe = [p.pid, p.create_time()], p.exe()
            if self.trusted_by_user(exe):
                return
            with self.freeze_lock:  # Sysmon và vòng dò có thể cùng bắt: chỉ đóng băng một lần, kẻo không mở lại được
                if tuple(item) in self.frozen_once:
                    return
                self.frozen_once.add(tuple(item))
            p.suspend()
        except psutil.Error as e:
            return self.log(80, "", f"{msg}; không tạm dừng được: {e}")
        self.log(60, exe, f"{msg}; đã tạm dừng PID {p.pid}", frozen=[item])

    def check_process(self, pid):
        if not shield.SETTINGS["realtime"]:
            return
        self.defense.on_process(pid)
        try:
            if not self.enabled("behavior") or from_antivirus(psutil.Process(pid)):
                return
        except psutil.Error:
            return
        protection.ProtectedApp.check_process(self, pid)

    def process_loop(self, stop):
        seen, tick = set(psutil.pids()), 0
        self.io_old = io_new = protection.write_snapshot()
        while not stop.wait(0.3):
            tick += 1
            if tick % 10 == 0:  # mốc ghi đĩa, để báo động chọn đúng tiến trình đang ghi dồn dập
                self.io_old, io_new = io_new, protection.write_snapshot()
            if tick % 200 == 0:  # mỗi phút trả RAM nhàn rỗi cho Windows
                defense.trim_memory()
            now = set(psutil.pids())
            for pid in now - seen:
                try:
                    self.check_process(pid)
                    self.check_code(pid)
                except Exception as e:
                    self.log(0, "", f"Lỗi kiểm tra PID {pid}: {e}")
            seen = now
