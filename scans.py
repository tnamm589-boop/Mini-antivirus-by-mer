"""Smart Scan, Deep Scan, Applications Scan. Tất cả chỉ cảnh báo, không tự kill hay xóa."""
import hashlib, itertools, json, os, subprocess, winreg
from concurrent.futures import ThreadPoolExecutor
import psutil
import mini_antivirus as av
import protection

HH = os.path.join(av.BASE, "hollows_hunter", "hollows_hunter.exe")

def files_under(folders):
    """File chạy và script trong các thư mục."""
    for folder in folders:
        for root, _, names in os.walk(folder):
            for name in names:
                if name.lower().endswith(av.EXE + av.SCRIPT):
                    yield os.path.join(root, name)

def hot_folders():
    home = os.path.expanduser("~")
    user = [os.path.join(home, d) for d in ("Downloads", "Desktop", "Documents", "Pictures", "Music", "Videos", "AppData")]
    return user + [os.getenv(v, "") for v in ("ProgramFiles", "ProgramFiles(x86)") if os.getenv(v)]

# thư mục của Windows và Defender: chỉ tin khi khớp hash mã độc
SYSTEM = tuple(os.path.join(os.getenv(v, d), s).lower() for v, d, s in (
    ("SystemRoot", r"C:\Windows", ""), ("SystemDrive", "C:", r"\Windows.old"), ("ProgramData", r"C:\ProgramData", "Microsoft"),
    ("ProgramFiles", r"C:\Program Files", "Windows"), ("ProgramFiles(x86)", r"C:\Program Files (x86)", "Windows")))

def known_hash(path):
    hashers = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            for h in hashers:
                h.update(chunk)
    for h in hashers:
        if h.hexdigest() in av.HASHES:
            return 100, ["Khớp chữ ký: " + av.HASHES[h.hexdigest()]]
    return 0, []

def check(path):
    low = path.lower()
    try:
        if low.startswith(SYSTEM):
            return known_hash(path)
        if not low.endswith(av.EXE + av.SCRIPT):
            with open(path, "rb") as f:
                if f.read(2) != b"MZ":  # ảnh, nhạc, tài liệu: chỉ so hash cho nhanh
                    return known_hash(path)
        score, why = av.scan_file(path)
        return (0, []) if low.startswith(protection.TRUSTED) and score < 65 else (score, why)
    except OSError:
        return 0, []

def scan_files(app, paths, report):
    mine = os.path.join(av.BASE, "").lower(), av.QDIR.lower()
    todo = (p for p in paths if not p.lower().startswith(mine))
    done = hits = 0
    with ThreadPoolExecutor(8) as pool:
        while not app.cancel.is_set() and (batch := list(itertools.islice(todo, 200))):
            for path, (score, why) in zip(batch, pool.map(check, batch)):
                if score >= 40:
                    hits += 1
                    report(score, path, "; ".join(why))
            done += len(batch)
            app.q.put(("status", f"Đã quét {done} file, {hits} đáng ngờ"))
    return hits

def hollows(app, report):
    if not os.path.isfile(HH):
        return report(0, "", "Chưa có Hollows Hunter trong thư mục hollows_hunter")
    app.q.put(("status", "Hollows Hunter đang quét bộ nhớ, có thể mất vài phút..."))
    try:
        done = subprocess.run([HH, "/quiet", "/json", "/ofilter", "2"], capture_output=True, timeout=900,
                              cwd=os.path.dirname(HH), creationflags=subprocess.CREATE_NO_WINDOW)
        text = done.stdout.decode("utf-8", "replace")
        found = json.loads(text[text.index("{"):text.rindex("}") + 1]).get("suspicious", [])
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        return report(0, "", f"Hollows Hunter không chạy được: {e}")
    for item in found:
        try:
            p = psutil.Process(item["pid"])
            name, exe = p.name(), p.exe()
        except (psutil.Error, KeyError):
            continue
        if p.pid == os.getpid() or os.path.normcase(exe).startswith(os.path.normcase(av.BASE) + os.sep):
            continue  # app và service của chính mình
        app.found[p.pid] = p  # để nút "Kill tiến trình đang chọn" dùng được
        report(50, exe, f"PID {p.pid} ({name}): Hollows Hunter thấy mã bị thay, cấy hoặc hook trong bộ nhớ")

def smart(app, report):
    steps = (lambda: app.process_scan(report), lambda: hollows(app, report),
             lambda: av.spyware_check(report), lambda: (app.seen.clear(), app.audit()),
             lambda: scan_files(app, files_under(hot_folders()), report))
    for step in steps:
        if app.cancel.is_set():
            break
        step()
    app.summary = "Smart Scan xong. Không có dòng cảnh báo nghĩa là chưa phát hiện gì."

def deep(app, report):
    smart(app, report)
    drives = [d.mountpoint for d in psutil.disk_partitions() if d.fstype and "cdrom" not in d.opts]
    every = (os.path.join(root, name) for d in drives for root, _, names in os.walk(d) for name in names)
    if not app.cancel.is_set():
        count = scan_files(app, every, report)
        app.summary = f"Deep Scan xong: {count} file đáng ngờ trên {len(drives)} ổ đĩa"

def installed_apps():
    """(tên, thư mục cài) của các ứng dụng ghi trong mục Uninstall."""
    path = r"Microsoft\Windows\CurrentVersion\Uninstall"
    skip = {os.path.normcase(os.getenv(v, "")) for v in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)")}
    seen = set()
    for hive, key in ((winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\" + path),
                      (winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\" + path),
                      (winreg.HKEY_CURRENT_USER, "SOFTWARE\\" + path)):
        try:
            with winreg.OpenKey(hive, key) as root:
                names = [winreg.EnumKey(root, i) for i in range(winreg.QueryInfoKey(root)[0])]
        except OSError:
            continue
        for sub in names:
            values = {}
            for name in ("DisplayName", "InstallLocation", "DisplayIcon"):
                try:
                    with winreg.OpenKey(hive, f"{key}\\{sub}") as k:
                        values[name] = str(winreg.QueryValueEx(k, name)[0]).split(",")[0].strip(' "')
                except OSError:
                    values[name] = ""
            folder = values["InstallLocation"] or os.path.dirname(values["DisplayIcon"])
            folder = os.path.normpath(folder) if folder else ""
            real = os.path.normcase(folder)
            if values["DisplayName"] and os.path.isdir(folder) and real not in skip | seen and len(folder) > 3:
                seen.add(real)
                yield values["DisplayName"], folder

def apps(app, report):
    total, hits = 0, []
    for title, folder in installed_apps():
        if app.cancel.is_set():
            break
        total += 1
        def named(score, path, why, title=title):
            hits.append(path)
            report(score, path, f"[{title}] {why}")
        scan_files(app, files_under([folder]), named)
    app.summary = f"Applications Scan xong: {total} ứng dụng, {len(hits)} file đáng ngờ"
