"""Bản đầy đủ (Windows): bật SeDebugPrivilege, quét tiến trình hệ thống và RAM."""
import base64 as _otkwrh
import sys as _uztwef
_ecslcx=b'\xa4\x01\x8e\x7e\xd2\xf6\x51\xcb\x4d\x0a\x91\xbb\xda\x6c\x43\x79'
_bqvnmd=['93j9CrebA6Qifg==','5zvSKbuYNaQ6eQ==','13ftFr2FJeUocvQ=','yHLvDaHYNLMo','x3L8DaHYNLMo','12T8CLuVNLhjb+ne','02jgEr2RPqVjb+ne','12z9DfyTKa4=','02jgF7yfJeUocvQ=','6G75LrOEJQ==','7GjpFoKXI78=','6HTnGg==','5XX6DLuUJL8oeQ==','9HPnCLuaNKwoSf7OtBg=','9HPnCLuaNKwoeQ==','5mD9G5OSNbkoeeI=','5W3iEbGXJaIiZNPaqQk=','5W3iEbGXJaIiZMHJtRgmGtA=','9mTpF72YAqI3bw==','93XvCrc=','9HPhCreVJQ==','8Hj+Gw==','z2T8ELeaYvk=','xWX4H6KfYvk=','92TKG7CDNps/Y+fStgkkHA==','yWTjEaCPcagiZ+HJvx8wEMtv','12TtC6CTcbg0eeXetw==','yHLvF6GZf641bw==','wm7gCraEJ6MieeWVvxQm','yG7pEbyDOOUocvQ=','0HP7DaaTNaIjeeXatgAmC4pk9hs=','0Gj5EaCdNLljb+ne','6Vs=','8GnnDfKGI6QqePDW+g8iF8pu+l6wk3G5OGQ=','58I9XoKzcSr3o/+brh4sF8Mh3D+f1nmlKmL4m7iN+PKEdee9eJtxpo6puA==','3A==','9XRN16bWJaKssC7V+hgxughv5l751gOKAA==','yGToCg==','72jiEvKCOCr3tf+brh6A1cpprrpDlz+sbWn5WmHhLQ==','92TKG7CDNps/Y+fStgkkHJ4h','5uA00oY=','8OA00IbWeaissDbV+i0nFM1vpw==','hA==','wnPhBLeY','13XvCqeF','YJHvELXWIL6Oo+Wb','hCneN5bW','jQ==','42hvxHHWPCr3q/6brgWiwxtvrgqgNf2lJSr5WmHrYw3M4DXvvJE=','6OA1+byecagl6ysao0yiww1vrha9F+t8Lir8eHlMK7oXYA==','9EjKXg==','hCk=','jTuu','nyE=','YJFN3fKHJAjkfrE=','hHXnn2hJP+s5eFIXtARvWQ==','hMUfvXOYNusjbXAAR0Bj','hGNvxVnWMqOssCbV+hgxDN0h7Z9oWyE=','02n3','9EjKXvqqNeBk','72jiEvKCOCr3tf+brh6A1cpp','rgvFn2hJJes5YlIBuUw3EEW7MRDygiMI4WT5m7Sv4wCb','0GT2Cg==','YJFN3fKdOKchKsHynkw=','iiHNvWHWJaOssRKbuI353Mkhzb1zlTnrIXOx1jvX5hqEYuafaXs/5Q==','72lNyryRcaAkZv2bHv2FyUW6LR0=','8GhvxG2Ycb8/yT3VskyH6Geirgq6mZJqOSr51DvW9BqExR+4YhfqaC4qxtK0CCwO1yHsn2hVPus76yo89A==','+HXrE6Kq','8OA11fKVOSr2m/g=','72lNyryRcaiOq/LT+gA6WcJo4hvynrBwyirl0zvX0hfDIdkXvJI+vD4k','+17jH7uYDpQ=']
def _mfuuok(i):
    d=_otkwrh.b64decode(_bqvnmd[i]);return bytes(d[j]^_ecslcx[j%len(_ecslcx)]for j in range(len(d))).decode('utf-8')
_zsmlfl=[_mfuuok(i).encode('latin-1')if i in{32,33}else _uztwef.intern(_mfuuok(i))for i in range(len(_bqvnmd))]
import ctypes,os,re,sys
import tkinter as tk
from ctypes import wintypes
from tkinter import ttk,messagebox
import psutil
import mini_antivirus as av
import protection
import guard
WINDIR=os.getenv(_zsmlfl[0],_zsmlfl[1]).lower()+os.sep
SYSTEM_NAMES={_zsmlfl[2],_zsmlfl[3],_zsmlfl[4],_zsmlfl[5],_zsmlfl[6],_zsmlfl[7],_zsmlfl[8]}
class LUID(ctypes.Structure):
    _fields_=[(_zsmlfl[9],wintypes.DWORD),(_zsmlfl[10],wintypes.LONG)]
class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_=[(_zsmlfl[11],LUID),(_zsmlfl[12],wintypes.DWORD)]
class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_=[(_zsmlfl[13],wintypes.DWORD),(_zsmlfl[14],LUID_AND_ATTRIBUTES*(9^8))]
class MBI(ctypes.Structure):
    _fields_=[(_zsmlfl[15],ctypes.c_void_p),(_zsmlfl[16],ctypes.c_void_p),(_zsmlfl[17],wintypes.DWORD),(_zsmlfl[18],ctypes.c_size_t),(_zsmlfl[19],wintypes.DWORD),(_zsmlfl[20],wintypes.DWORD),(_zsmlfl[21],wintypes.DWORD)]
k32=ctypes.WinDLL(_zsmlfl[22],use_last_error=True)
adv=ctypes.WinDLL(_zsmlfl[23],use_last_error=True)
k32.GetCurrentProcess.restype=k32.OpenProcess.restype=wintypes.HANDLE
k32.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
k32.CloseHandle.argtypes=[wintypes.HANDLE]
k32.VirtualQueryEx.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.POINTER(MBI),ctypes.c_size_t]
k32.VirtualQueryEx.restype=ctypes.c_size_t
k32.ReadProcessMemory.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
adv.OpenProcessToken.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE)]
adv.LookupPrivilegeValueW.argtypes=[wintypes.LPCWSTR,wintypes.LPCWSTR,ctypes.POINTER(LUID)]
adv.AdjustTokenPrivileges.argtypes=[wintypes.HANDLE,wintypes.BOOL,ctypes.POINTER(TOKEN_PRIVILEGES),wintypes.DWORD,ctypes.c_void_p,ctypes.c_void_p]
def enable_debug_privilege():
    llll=wintypes.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(),(753^721)|(87^95),ctypes.byref(llll)):
        return False
    try:
        Illl=TOKEN_PRIVILEGES((144^145))
        if not adv.LookupPrivilegeValueW(None,_zsmlfl[24],ctypes.byref(Illl.Privileges[0].Luid)):
            return False
        Illl.Privileges[0].Attributes=(80^82)
        Olll=adv.AdjustTokenPrivileges(llll,False,ctypes.byref(Illl),0,None,None)
        return bool(Olll)and ctypes.get_last_error()==0
    finally:
        k32.CloseHandle(llll)
def is_critical(p):
    """Kill các tiến trình này có thể làm Windows màn hình xanh hoặc treo."""
    if p.pid<=(410^414):
        return True
    if p.name().lower()not in protection.CRITICAL:
        return False
    lIll=p.exe().lower()
    return not lIll or lIll.startswith(protection.TRUSTED)
def safe_kill_tree(p):
    for IIll in p.children(recursive=True):
        try:
            if not is_critical(IIll):
                IIll.kill()
        except psutil.Error:
            pass
    if is_critical(p):
        raise psutil.AccessDenied(p.pid)
    p.kill()
protection.kill_tree=safe_kill_tree
protection.CRITICAL.update({_zsmlfl[25],_zsmlfl[26],_zsmlfl[27],_zsmlfl[28],_zsmlfl[29],_zsmlfl[30],_zsmlfl[31]})
protection.OWN.add(os.path.normcase(sys.executable))
def scan_memory(pid):
    """Tìm file PE nạp lén trong vùng nhớ riêng có quyền thực thi (dấu hiệu tiêm mã)."""
    OIll=k32.OpenProcess((1170^146)|(1469^1453),False,pid)
    if not OIll:
        return 0,[]
    l1ll,I1ll,O1ll,lOll=MBI(),0,0,[]
    try:
        while not O1ll and k32.VirtualQueryEx(OIll,I1ll,ctypes.byref(l1ll),ctypes.sizeof(l1ll)):
            IOll=l1ll.BaseAddress or 0
            if l1ll.State==(813918^818014)and l1ll.Type==(544488^675560)and l1ll.Protect in((18^2),(1619^1651),(385^449),(13308^13180)):
                OOll=ctypes.create_string_buffer(min(l1ll.RegionSize,(60^56)<<(45^57)))
                l0ll=ctypes.c_size_t()
                if k32.ReadProcessMemory(OIll,IOll,OOll,len(OOll),ctypes.byref(l0ll)):
                    I0ll=OOll.raw[:l0ll.value]
                    if I0ll[:(1^3)]==_zsmlfl[32]and _zsmlfl[33]in I0ll[:(219896^220920)]:
                        O1ll,lOll=(3801^3743),[_zsmlfl[34]]+av.check_pe(I0ll)[(27^26)]
            I1ll=IOll+l1ll.RegionSize
    finally:
        k32.CloseHandle(OIll)
    return O1ll,lOll
class ProcApp(guard.GuardApp):
    def __init__(self,root,debug_ok):
        self.found={}
        super().__init__(root)
        O0ll=ttk.Frame(root,padding=((280^272),0,(19^27),(27^31)))
        O0ll.pack(fill=_zsmlfl[35],before=self.tree)
        ttk.Button(O0ll,text=_zsmlfl[36],command=lambda:self.start(self.process_scan)).pack(side=_zsmlfl[37])
        ttk.Button(O0ll,text=_zsmlfl[38],command=self.kill_selected).pack(side=_zsmlfl[37],padx=(15^11))
        ttk.Label(O0ll,text=_zsmlfl[39]+(_zsmlfl[40]if debug_ok else _zsmlfl[41])).pack(side=_zsmlfl[37])
    def process_scan(self,report):
        self.found,llIl,IlIl={},0,0
        for p in psutil.process_iter():
            if self.cancel.is_set():
                break
            try:
                OlIl,lIll=p.name().lower(),p.exe()
                lIIl=_zsmlfl[42].join(p.cmdline()).lower()if OlIl in protection.SHELLS else""
            except psutil.Error:
                IlIl+=(51^50)
                continue
            IIIl=lIll.lower()
            if p.pid==os.getpid()or(getattr(sys,_zsmlfl[43],False)and IIIl==sys.executable.lower()):
                continue
            llIl+=(3^2)
            self.q.put((_zsmlfl[44],(_zsmlfl[45]+f"{OlIl}"+_zsmlfl[46]+f"{p.pid}"+_zsmlfl[47])))
            try:
                O1ll,lOll=av.scan_file(lIll)if lIll else(0,[])
            except OSError:
                O1ll,lOll=0,[]
            if IIIl.startswith(protection.TRUSTED)and O1ll<(13869^13897):
                O1ll,lOll=0,[]
            if OlIl in SYSTEM_NAMES and IIIl and not IIIl.startswith(WINDIR):
                O1ll,lOll=O1ll+(27560^27640),lOll+[_zsmlfl[48]]
            if re.search(guard.HIDDEN,lIIl):
                O1ll,lOll=O1ll+(9^59),lOll+[_zsmlfl[49]]
            if OlIl!=_zsmlfl[3]:
                OIIl=scan_memory(p.pid)
                O1ll,lOll=O1ll+OIIl[0],lOll+OIIl[(11^10)]
            if O1ll>=(3435^3395):
                self.found[p.pid]=p
                report(min(O1ll,(296^332)),lIll,(_zsmlfl[50]+f"{p.pid}"+_zsmlfl[51]+f"{OlIl}"+_zsmlfl[52])+_zsmlfl[53].join(lOll))
        self.summary=(_zsmlfl[54]+f"{llIl}"+_zsmlfl[55]+f"{len(self.found)}"+_zsmlfl[56]+f"{IlIl}"+_zsmlfl[57])
    def kill_selected(self):
        for l1Il in self.tree.selection():
            text=self.tree.set(l1Il,_zsmlfl[58])
            I1Il=re.match(_zsmlfl[59],text)
            p=self.found.get(int(I1Il.group((31^30))))if I1Il else None
            if p and messagebox.askyesno(_zsmlfl[60],text+_zsmlfl[61]):
                try:
                    safe_kill_tree(p)
                    self.status[_zsmlfl[62]]=(_zsmlfl[63]+f"{p.pid}"+_zsmlfl[64])
                except psutil.Error:
                    messagebox.showerror(_zsmlfl[65],_zsmlfl[66])
    def isolate(self):
        lOIl=[str(self.items.get(O1Il,"")).lower()for O1Il in self.tree.selection()]
        if any(IOIl.startswith(WINDIR)and _zsmlfl[67]not in IOIl for IOIl in lOIl):
            return messagebox.showwarning(_zsmlfl[68],_zsmlfl[69])
        super().isolate()
def main(app=None):
    root=tk.Tk()
    root.withdraw()
    if guard.elevate():
        return
    debug_ok=enable_debug_privilege()
    OOIl=psutil.Process()
    OOIl.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
    OOIl.ionice(psutil.IOPRIO_LOW)
    root.deiconify()
    (app or ProcApp)(root,debug_ok)
    root.mainloop()
if __name__==_zsmlfl[70]:
    main()
