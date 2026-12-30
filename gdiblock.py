"""Chặn hàm vẽ GDI bên trong MỘT tiến trình nghi vấn (Windows).
Cách làm: đổi vài byte đầu của hàm vẽ, trong bộ nhớ riêng của tiến trình đó, thành "return 0".
Thử tay: python gdiblock.py <PID>   (nhấn Enter để bỏ chặn)
"""
import contextlib, ctypes, functools, os, struct, sys
from ctypes import wintypes
import psutil

# Chỉ chặn hàm LẤY vùng vẽ và ĐƯA hình ra. Số = số tham số (tiến trình 32-bit phải tự dọn stack).
BLOCK = {
    "user32.dll": {"GetDC": 1, "GetWindowDC": 1, "GetDCEx": 3, "DrawIcon": 4, "DrawIconEx": 9,
                   "InvertRect": 2, "FillRect": 3},
    "gdi32.dll": {"CreateDCA": 4, "CreateDCW": 4, "BitBlt": 9, "StretchBlt": 11, "PlgBlt": 10, "MaskBlt": 12,
                  "PatBlt": 6, "GdiAlphaBlend": 11, "GdiTransparentBlt": 11, "StretchDIBits": 13,
                  "SetDIBitsToDevice": 12, "SetPixel": 4, "SetPixelV": 4, "Ellipse": 5, "Rectangle": 5,
                  "Polygon": 3, "TextOutA": 5, "TextOutW": 5},
}
WINDIR = os.getenv("SystemRoot", r"C:\Windows").lower() + os.sep

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
H, D, P, Z = wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, ctypes.c_size_t
k32.OpenProcess.restype, k32.OpenProcess.argtypes = H, [D, wintypes.BOOL, D]
k32.CloseHandle.argtypes = [H]
k32.IsWow64Process.argtypes = [H, ctypes.POINTER(wintypes.BOOL)]
k32.ReadProcessMemory.argtypes = k32.WriteProcessMemory.argtypes = [H, P, P, Z, ctypes.POINTER(Z)]
k32.VirtualProtectEx.argtypes = [H, P, Z, D, ctypes.POINTER(D)]
k32.FlushInstructionCache.argtypes = [H, P, Z]
psapi.EnumProcessModulesEx.argtypes = [H, ctypes.POINTER(wintypes.HMODULE), D, ctypes.POINTER(D), D]
psapi.GetModuleBaseNameW.argtypes = [H, wintypes.HMODULE, wintypes.LPWSTR, D]

def read_memory(handle, address, size):
    buf, got = ctypes.create_string_buffer(size), Z()
    if not k32.ReadProcessMemory(handle, address, buf, size, ctypes.byref(got)) or got.value != size:
        raise OSError(f"không đọc được bộ nhớ (lỗi {ctypes.get_last_error()})")
    return buf.raw

def write_memory(handle, address, data):
    old = D()
    if not k32.VirtualProtectEx(handle, address, len(data), 0x40, ctypes.byref(old)):  # cho phép ghi
        raise OSError(f"không đổi được quyền bộ nhớ (lỗi {ctypes.get_last_error()})")
    ok, error = k32.WriteProcessMemory(handle, address, data, len(data), None), ctypes.get_last_error()
    k32.VirtualProtectEx(handle, address, len(data), old, ctypes.byref(old))
    k32.FlushInstructionCache(handle, address, len(data))
    if not ok:
        raise OSError(f"không ghi được bộ nhớ (lỗi {error})")

def modules(handle, flag):
    """{tên dll: địa chỉ nạp} của tiến trình; rỗng nếu nó chưa nạp xong."""
    array, needed = (wintypes.HMODULE * 1024)(), D()
    if not psapi.EnumProcessModulesEx(handle, array, ctypes.sizeof(array), ctypes.byref(needed), flag):
        return {}
    name, found = ctypes.create_unicode_buffer(260), {}
    for module in array[:needed.value // ctypes.sizeof(wintypes.HMODULE)]:
        if psapi.GetModuleBaseNameW(handle, module, name, 260):
            found.setdefault(name.value.lower(), module)
    return found

def exports(read, base):
    """Bảng export của một DLL ngay trong bộ nhớ: (loại CPU, {tên hàm: địa chỉ hoặc "dll.Hàm"})."""
    pe = base + struct.unpack("<I", read(base + 0x3C, 4))[0]
    head = read(pe, 0x90)
    machine, magic = struct.unpack_from("<H", head, 4)[0], struct.unpack_from("<H", head, 24)[0]
    rva, size = struct.unpack_from("<II", head, 24 + (112 if magic == 0x20B else 96))
    blob = read(base + rva, size)
    count, funcs, names, ords = struct.unpack_from("<IIII", blob, 24)
    if min(funcs, names, ords) < rva:
        raise OSError("bảng export lạ")
    text = lambda at: blob[at:blob.find(b"\0", at)].decode("ascii", "ignore")
    found = {}
    for i in range(count):
        name = text(struct.unpack_from("<I", blob, names - rva + 4 * i)[0] - rva)
        index = struct.unpack_from("<H", blob, ords - rva + 2 * i)[0]
        target = struct.unpack_from("<I", blob, funcs - rva + 4 * index)[0]
        # trỏ ngược vào chính bảng export nghĩa là chuyển tiếp sang DLL khác
        found[name] = text(target - rva) if rva <= target < rva + size else base + target
    return machine, found

def resolve(read, mods, dll, name, cache, depth=0):
    """(loại CPU, địa chỉ) của hàm, đi theo cả export chuyển tiếp."""
    if dll not in mods or depth > 3:
        return None
    if dll not in cache:
        cache[dll] = exports(read, mods[dll])
    machine, table = cache[dll]
    target = table.get(name)
    if isinstance(target, str):
        other, _, func = target.rpartition(".")
        return resolve(read, mods, other.lower() + ".dll", func, cache, depth + 1)
    return (machine, target) if target else None

def stub(machine, args):
    """Mã "return 0" đúng kiểu gọi hàm của CPU đó."""
    if machine == 0x8664:
        return b"\x33\xc0\xc3"                                # xor eax,eax; ret
    if machine == 0x14C:
        return b"\x33\xc0\xc2" + struct.pack("<H", 4 * args)  # xor eax,eax; ret 4*n (stdcall)
    return None  # CPU khác (ARM64...): không đụng vào

@contextlib.contextmanager
def opened(pid):
    """Handle sửa bộ nhớ; tạm dừng tiến trình trong lúc sửa (đang đóng băng sẵn thì vẫn giữ nguyên)."""
    process = psutil.Process(pid)
    handle = k32.OpenProcess(0x0438, False, pid)  # QUERY_INFORMATION | VM_OPERATION | VM_READ | VM_WRITE
    if not handle:
        raise OSError(f"không mở được tiến trình (lỗi {ctypes.get_last_error()})")
    try:
        process.suspend()
        try:
            yield handle
        finally:
            process.resume()
    finally:
        k32.CloseHandle(handle)

def block(pid):
    """Chặn vẽ trong tiến trình pid. Trả về [(địa chỉ, byte gốc)]; rỗng nếu nó chưa nạp user32/gdi32."""
    if pid == os.getpid() or psutil.Process(pid).exe().lower().startswith(WINDIR):
        raise OSError("không chặn vẽ tiến trình của Windows hoặc của chính antivirus")
    undo, failed = [], None
    with opened(pid) as handle:
        wow64 = wintypes.BOOL()
        k32.IsWow64Process(handle, ctypes.byref(wow64))
        mods = modules(handle, 1 if wow64.value else 2)  # chỉ DLL 32-bit, hoặc chỉ 64-bit
        read, cache = functools.partial(read_memory, handle), {}
        for dll, functions in BLOCK.items():
            for name, args in functions.items():
                try:
                    found = resolve(read, mods, dll, name, cache)
                    code = found and stub(found[0], args)
                    if code:
                        original = read(found[1], len(code))
                        if original != code:  # chưa bị chặn từ trước
                            write_memory(handle, found[1], code)
                            undo.append((found[1], original))
                except (OSError, struct.error) as e:
                    failed = e
    if failed and not undo:
        raise OSError(f"không chặn được: {failed}")
    return undo

def unblock(pid, undo):
    with opened(pid) as handle:
        for address, original in undo:
            write_memory(handle, address, original)

if __name__ == "__main__":
    target = int(sys.argv[1])
    done = block(target)
    input(f"Đã chặn {len(done)} hàm vẽ trong PID {target}. Nhấn Enter để bỏ chặn...")
    unblock(target, done)
