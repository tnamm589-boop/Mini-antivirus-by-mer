"""Đoán một file làm được gì qua tên hàm trong nó."""
# (khả năng, tên hàm/chuỗi trong file, số cái cần thấy, điểm)
RISKY = (
    ("gây màn hình xanh", (b"RtlSetProcessIsCritical", b"RtlSetThreadIsCritical", b"NtRaiseHardError"), 1, 40),
    ("ghi thẳng ổ đĩa (MBR)", (b"PhysicalDrive", "PhysicalDrive".encode("utf-16le"), b"WriteFile"), 2, 40),
    ("tiêm mã vào tiến trình khác", (b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread"), 3, 40),
    ("ghi phím", (b"SetWindowsHookEx", b"GetAsyncKeyState", b"GetForegroundWindow"), 3, 30),
    ("vẽ đè màn hình kiểu GDI malware", (b"GetDC", b"BitBlt", b"StretchBlt", b"PatBlt"), 3, 30),
)

def code_can(exe):
    with open(exe, "rb") as f:
        data = f.read(10 << 20)
    hits = [(name, points) for name, keys, need, points in RISKY if sum(k in data for k in keys) >= need]
    return min(sum(points for _, points in hits), 100), [name for name, _ in hits]
