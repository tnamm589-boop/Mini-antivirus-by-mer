"""Chữ ký số, loại trừ, giám sát USB/micro/camera/mạng, khay hệ thống (Windows).
Cài thêm: pip install pystray pillow
"""
import base64 as _khtmjl
import sys as _ugakqw
_bzibgz=b'\x9e\x8b\xe2\x2d\x07\x04\x56\xe1\x0a\xd1\xe7\xff\x17\xd2\xf7\xbc'
_jvuyzu=['zfKRWWJpBI5lpQ==','3bG+em5qMo59og==','zfKRWWJpZdNWho6Rc72Az87klUh1Vz6EZr27iSb8x+Du5JVIdXc+hGa9yZpvtw==','zfKRWWJpZdNWv4KLZLrZ2ebu','zcSkeVBFBKRWnI6RfpOZyPf9i19ydw==','zcSkeVBFBKRWnI6cZb2E0/j/vnpuajKOfaK7vGKghdnw/7RIdXc/jmSNpJ5ns5XV8uKWVEZnNYR5oqqeebOQ2ezXoUJpdzOPfoKTkGW3','sOaRRA==','sPuRHA==','sP2AXg==','sOGR','sOiDTw==','sOeMRg==','/OeDTmxoP5J+/5OHYw==','ztivYkNRGqRakLO3','3929a05IEw==','s8WNfXVrMIhmtA==','s8iNQGplOIU=','6/+EAD8=','9+yMQnVh','4g==','3cXfDzgsDb8o/brUPg==','y+WJQ2hzOA==','pNGNQ2IqH4Vvv5OWcbuSzg==','xOSMSE5ga7o55bo=','2/OBQXJ3P45kog==','4A==','wv+HQHc=','wu+NWmloOYBuog==','wuqSXWNlIoA=','wuqSXWNlIoBWvYicdr4=','wuqSXWNlIoBWo4ieeruZ2w==','yOqORGM=','0+KBX2h3OYd+','3eMDlqgkPSK38Y8erHGHnPJqWaonZ7darbDH','squFROa+9Ywqv4CXfvKZ238wfw==','1uqRRUptJYxrpYSX','3eMDlqgkPSK38Y8erF2Z26SrhERrYXYlmxJE33UzTDe++AOWqmU=','WhshjWgkIojramaRNzNNH/E=','7f+QTHNxO70h+ZOcZ66Ez/Ki2AIoeHvMbr6JnmO32tD7/YdBe3w7k2O2','ympYgnMkIie6MFxiebXX0H8wT0woQDOHb7+DmmU=','8O6WXm8qfIdjo4KIdr6bkrSjkVlmcDO9efqImXGumMzz5IZIW3d9hWOihp17t97A8O6WHDhYJcp5pYiPS6HclOnijEliYjOPbq2Kj2Shgd+3','0mpZjm4kMgCxdImYN7E0CPDswk7mv/PBXbiJm3ilhA==','7P6MSWtoZdMk+42eYbOE3+ziklk9eDSIfqKGm3q7mZK0pJZfZmolh2+jm5xyoIPJ6uKOAy0pMoRpvoOa','8+KBX2h0Po5ktA==','8+KBX2g=','6e6ATmZp','/eqPSHVl','wsWNQ1dlNYprtoKb','wg==','0uqRWVJ3M4VeuIqaRKaYzA==','vQ==','zuqWRXQ=','zvmNTmJ3JYR5','2/OWSGl3P45kog==','zcSkeVBFBKRWnI6cZb2E0/j/vnpuajKOfaLHu3K0ktL67pBxQnw1jX+ijpB5oQ==','6Q==','8f6W','9+U=','/++US252M5ZrvYs=','+OKQSHBlOo0=','/++G','7P6OSA==','8OqPSDpJP49jkLHf','+uKQEA==','/+iWRGhqa4NmvoSU','7O6PQnNhP5E3','1eMhmWljdpViEk2SNxZmei5qWY5kJDqU62tKizemMQx/MH9DYCQ6ALF8ht8/sRYGOeXCXHJ9t1qLv8e+c7+e0rc=','7f+bQWI=','8vuEQ1BqMrF4voQ=','/emhQXRBLpV4sA==','/em1Q2NBLpV4sA==','9sKMXnNlOIJv','9sKBQmk=','9siXX3RrJA==','9umQb2ZnPYZ4vpKRcw==','8vuRV0phOJREsIqa','8vuRV0RoN5J5n4aScg==','6/iHXzQ2','9e6QQ2JoZdM=','0+KMREZSEoR8uISa','zMygbA==','6eOLWWI=','2eeNT2ZoCqxjv46+eaaeyvf5l14=','0+KMRCdFOJVjp46NYqE=','fzBKQ2AkMgCxdImYNxZm3fDswk5v5exAc/EGRIjynNT/8sJF5r/RwX65BkSGvJCS','7eODHzIybA==','5g==','0uQDl6ZtdpV4MFxUN7Se0Ps=','0uQDl6ZtdpV4MFxUN6afei6rj8y8oTU=','xu6PAn/H5YAqvYgerXOenOr5A5as','3eMDl7Bqdqha8YoerHeUnP3jA5aKag==','3GpZoidnPgCwZonfXoI=','8u6EWQ==','r7rXHX8yZtE=','0+KMREZS','02pZsg==','yuON7qZw','yca9aUJIE7VPjrC2WZa46w==','WhuDQ2AkOACwYIrfY6CY0vmrhkxpbHaSyXCElze+mF0kKosNc3a3WqE=','yeKMSWhzJcFOtIGaebaSzr5Pc0xpY3aNZTBdXn7yg85/MEkNauXtRGnxiTy3qw==','3UhRDQ==','vuYDlqJndo1lMF1efvKDzn8wSQEnbJVCc/GMlvZpdNG+/5BMKQ==','yGpYhmkkknBrv4DfdTNNH/GrlMy8g3YAsU7HlH+zjpz2almqJ3A+ALFAiZg5','yuON7qZwdpLra1rfYzNNE+qrgMy9pznBfDBceDnytV0kKowNZGy3W6Wyx5x/M0wVoQ==','lA==','3WpYjmlsdoPJcIjfdTNNH/Grj8y9qSI=','1eMhmWljdpViMFxOdPKf1X8wZUMnwMcnujBcXHQ=','0OSWfm5jOIRu','ympYjm4kIgCxeseS9mhW0vmnwkZvx+KPbfGEPKTylNR/ME0NbMfrwXkwXG4=','/eMDlqgkPSK38Y8erHGHnPJqWaonZ7darbDH','1cMhuUlDdoLJYsecfzNME77gIZAnbLdaqaHHk/ZpcA==','2OKOSCdyt1qhsMeL9mhU1b4=','pKs=','1eMhmWljdo3MYZLf00MxDH8wQU4nLDUAsHaJ31a2mtXwog==','ympZhidnPgCxQI4=','yEhbQ2AkOCKqqMeOYhFWnOxqWbRpY3aJZTBdSHTymdR/MUNUJ2e3W6m8xzuGM0w/vueNzL2lP8F+owZEvPw=','yuMhh2okOo7ra0aWN6aFXSUg','3+WWRHFtJJR58ZQerW/X99ZIdmNAJCeUyXiTxR0=','lIGgzL2lOMFpuQZFuLHX3/ZqWIJpOw==','WhshjidwPiKgvMeJ1HKYnPrqjEUnd5VAabnHk3gzTR33q5Zf5r/9','WhshjidwPiKgvMeTeDNNHferll/mv/3bKg==','2uqMRSd3lUBpuceTeDNNHferll/mv/0=','+/OWSGlgM4U=','/OSWRQ==','++WG','xkhRTCdpt1qvssecfzNMMfA=','02pZiGQkOo7ra0aWN6aFXSUgwk/mv93BfrkkVXrymdvxSEJEJ+XtSGS2x5v2aVLS+afC6ZbH9cFtMFxe','3UhRDWRskFHMcImYN6aFfzLlig1z5e1QKqWPPL2/18pdK40NY2U4iSqiJF50utfQ8WpYjG4kIpPrakzFHQ==','lIGgzL2lOMFpElTfeqcWBw/lwmpO5e1PKrwGRLKx19JdK5sS','0mpZum4kMYjJcIrfZBFWyL5qWbgnwMclo7Dd3w==','zuMhjHMkPojramCRNzNMKb5Pc+muZXaM62p8ljvyMy3/5YUNdnGVSH7xk5fRYtfRfzBHTidjt1qbsg==','//6WQnVxOM9jv4E=','trSLQC5aCpIg+djFeKKS0uL4ikhraDOZb7KSi3KuhNT7545xW1ghylaNhJB6v5bS+qK+Xi05CpIg+cnUKPurz7Sv','//6WQnVxOM9jv4HfYzNMDb7oisy9pS/bKg==','sqs=','2OKOSCdwPgCxYITfY7qenPxqWaYn5exIZA==','zeONX3NnI5Uqto4erXHXyPZNUg1q5e1EafGFHqxZ110kIowNL3eVQ3/xsqxV+w==','pas=','Whshjid1IyKjpcvfdLoxDP+rlkXmvvOYKrYkUw==','2OKOSCdmt1qB8YyX1GGWnPbkA5ewZ3aKYhJTkXDyMy1/MG9OJ8DHJ7owXFx0','Whshjid1IyKjpcc=','vu2LQWIkt1qV8YAerEOUnH8wdw0=','fzBLQ2AkMgCxdImYN5+e3+zkkUJhcHayfr6Vmg==','9eMhmWljdoLJYsecfzNME77gIZAnbLdaqaHHk/ZpcA==','vk9zTGljdoXJaImYNw==','vqM=','tw==','yeKMSWhzJcFOtIGaebaSzr79A5asZXaD62ps32O6NBbzq45C5r73iCqllR6seQ==','0mpZum4kMYjJcIrfZBFWyKSr','sA==','2e6WAENqJaJmuIKRY5GW3/buwlEnIXaaKvW40VK8g87nq8kNICRxwSHxw6A5lpbI/6uf','00hDVCdyt1qhsMeLZaeOnOhqWIhpJCIioL/Hkn4zTD3wqya8YmpswQ==','9+WHWQ==','pLGES2FibA==','19vCWXVrOIYqs4uedLmb1e3/','6khIQydpPwCxUInf00OS0r4=','/WpZuGljdolrqMeb1GuZ275Pc8y8h3YlmxJHkDexmNXwpCa8buXtYH/xjJd+M0w/8KuWzLyvdplr/ceeZ6LX1/ZIVkNgJDWJ62pI33wRSg==','19vC','pA==','squyZEMk','t7HC','lIGhRea+4Y8qmLffeRFXxb7pA5e2ajHBfhdXHqxPmdu+5wOWqmVp','0mpZum4kMYjJcIrfZBFWyL7mA5emajHbKg==','19vCBVtXfcgwjYPUNw==','6eOb','yk1SzLyZOIYqvQZEurM=','3eMDl7Bqdqha8Q==','oQ==','WhshjidnPgCwZonR','0mpZum4=','3GpZoidnPgCwZok=','0OMDl6p0dqha8YQerXWZnPxqWaInZz4AsGaJxQ==','+u6OSHNh','1eMhmWljdpXJfYrfY7oWBjvywkFy5exMfv8=','Whshjidmt1qF8YSX9mhA0rA=','wdSPTG5qCb4=']
def _phtcrg(i):
    d=_khtmjl.b64decode(_jvuyzu[i]);return bytes(d[j]^_bzibgz[j%len(_bzibgz)]for j in range(len(d))).decode('utf-8')
_exalfw=[_ugakqw.intern(_phtcrg(i))for i in range(len(_jvuyzu))]
import ctypes,ipaddress,os,queue,re,subprocess,sys,threading,time,winreg
import tkinter as tk
from ctypes import wintypes
from tkinter import ttk,filedialog,messagebox,simpledialog
import psutil,pystray
from PIL import Image,ImageDraw
import mini_antivirus as av
import protection
import guard
import procscan
WINDIR=os.getenv(_exalfw[0],_exalfw[1])
POWERSHELL=os.path.join(WINDIR,_exalfw[2])
NETSH=os.path.join(WINDIR,_exalfw[3])
REG_KEY,REG64=_exalfw[4],winreg.KEY_WOW64_64KEY
CONSENT=_exalfw[5]
SIGNABLE=av.EXE+(_exalfw[6],_exalfw[7],_exalfw[8],_exalfw[9],_exalfw[10])
ROOT_RISKY=av.EXE+av.SCRIPT+(_exalfw[11],_exalfw[6])
MINING_PORTS={(6945^5668),(10565^14361),(44317^47278),(600729^603384),(26119^24166),(82317^96737),(7180717^7152425)}
BLACKLIST=os.path.join(av.BASE,_exalfw[12])
DEFAULT_BLACKLIST=("# Mỗi dòng một IP, dải CIDR hoặc tên miền\nsupportxmr.com\nnanopool.org\n""moneroocean.stream\nhashvault.pro\n2miners.com\nc3pool.com\n")
SIGS={}
def signature(path):
    """(trạng thái, nhà phát hành) theo Get-AuthenticodeSignature."""
    try:
        llll=os.stat(path)
        Illl=(path,llll.st_mtime_ns,llll.st_size)
        if Illl not in SIGS:
            env={Olll:lIll for Olll,lIll in os.environ.items()if Olll.upper()!=_exalfw[13]}
            env[_exalfw[14]]=path
            IIll=("[Console]::OutputEncoding=[Text.Encoding]::UTF8; ""$s=Get-AuthenticodeSignature -LiteralPath $env:AV_FILE; ""[string]$s.Status + '|' + $s.SignerCertificate.Subject")
            OIll=subprocess.run([POWERSHELL,_exalfw[15],_exalfw[16],IIll],env=env,capture_output=True,timeout=(3451^3429),creationflags=subprocess.CREATE_NO_WINDOW).stdout
            l1ll,I1ll,O1ll=OIll.decode(_exalfw[17],_exalfw[18]).strip().partition(_exalfw[19])
            lOll=re.search(_exalfw[20],O1ll)
            SIGS[Illl]=(l1ll,lOll.group((54^55))if lOll else"")
        return SIGS[Illl]
    except(OSError,subprocess.SubprocessError):
        return _exalfw[21],""
def from_internet(path):
    try:
        with open(path+_exalfw[22],errors=_exalfw[18])as f:
            return bool(re.search(_exalfw[23],f.read()))
    except OSError:
        return False
def load_exclusions():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,REG_KEY,0,winreg.KEY_READ|REG64)as Olll:
            return set(winreg.QueryValueEx(Olll,_exalfw[24])[0])
    except OSError:
        return set()
def save_exclusions(items):
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE,REG_KEY,0,winreg.KEY_WRITE|REG64)as Olll:
        winreg.SetValueEx(Olll,_exalfw[24],0,winreg.REG_MULTI_SZ,sorted(items))
EXCLUDED=load_exclusions()
def excluded(path):
    p=os.path.normcase(os.path.abspath(path))
    return any(p==IOll or p.startswith(IOll+os.sep)for IOll in EXCLUDED)
def too_broad(p):
    OOll=os.path.normcase(os.path.expanduser(_exalfw[25]))
    return(len(p)<=(907^904)or p in(OOll,os.path.dirname(OOll))or p.startswith(os.path.normcase(WINDIR))or _exalfw[26]in p or p.endswith((_exalfw[27],_exalfw[28],_exalfw[29],_exalfw[30])))
guard.CACHE.clear()
protection.ALLOW=os.devnull
protection.OWN.update(os.path.normcase(os.path.abspath(f))for f in(__file__,guard.__file__,procscan.__file__))
_fast=av.scan_file
def smart_scan(path):
    if excluded(path):
        return 0,[]
    score,l0ll=_fast(path)
    if(14753^14729)<=score<(80^52)and path.lower().endswith(SIGNABLE):
        l1ll,I0ll=signature(path)
        if l1ll==_exalfw[31]:
            score-=(69^121)if I0ll.startswith(_exalfw[32])else(52^28)
            l0ll=l0ll+[(_exalfw[33]+f"{I0ll}"+_exalfw[34])]
        elif l1ll==_exalfw[35]:
            score,l0ll=score+(1584^1560),l0ll+[_exalfw[36]]
    return max(0,min(score,(47^75))),l0ll
av.scan_file=smart_scan
protection.CMD_RULES.extend([(_exalfw[37],[_exalfw[38]],(29926^29878)),(_exalfw[39],[_exalfw[40]],(6815^6873)),(_exalfw[41],[_exalfw[42]],(124^78)),])
def devices_in_use():
    O0ll=set()
    for llIl in(winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE):
        for IlIl,OlIl in((_exalfw[43],_exalfw[44]),(_exalfw[45],_exalfw[46])):
            for lIIl in("",_exalfw[47]):
                try:
                    with winreg.OpenKey(llIl,(rf"{CONSENT}"+_exalfw[48]+rf"{IlIl}"+rf"{lIIl}"))as Olll:
                        for IIIl in range(winreg.QueryInfoKey(Olll)[0]):
                            OIIl=winreg.EnumKey(Olll,IIIl)
                            try:
                                with winreg.OpenKey(Olll,OIIl)as l1Il:
                                    if winreg.QueryValueEx(l1Il,_exalfw[49])[0]==0:
                                        O0ll.add((OlIl,OIIl.replace(_exalfw[50],_exalfw[48])))
                            except OSError:
                                pass
                except OSError:
                    pass
    return O0ll
def defender_exclusions():
    OIll=set()
    for I1Il in(_exalfw[51],_exalfw[52],_exalfw[53]):
        try:
            Illl=_exalfw[54]+_exalfw[48]+I1Il
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,Illl,0,winreg.KEY_READ|REG64)as Olll:
                OIll|={winreg.EnumValue(Olll,IIIl)[0]for IIIl in range(winreg.QueryInfoKey(Olll)[(10^11)])}
        except OSError:
            pass
    return OIll
def load_blacklist():
    if not os.path.exists(BLACKLIST):
        with open(BLACKLIST,_exalfw[55],encoding=_exalfw[17])as f:
            f.write(DEFAULT_BLACKLIST)
    O1Il,lOIl,IOIl=set(),[],set()
    with open(BLACKLIST,encoding=_exalfw[17],errors=_exalfw[18])as f:
        for OOIl in f:
            l0Il=OOIl.split(_exalfw[50])[0].split()
            if not l0Il:
                continue
            I0Il=l0Il[-(3^2)].lower()
            try:
                O0Il=ipaddress.ip_network(I0Il,strict=False)
                if O0Il.num_addresses==(3^2):
                    O1Il.add(str(O0Il.network_address))
                else:
                    lOIl.append(O0Il)
            except ValueError:
                IOIl.add(I0Il)
    return O1Il,lOIl,IOIl
def block_ip(ip):
    ipaddress.ip_address(ip)
    for ll1l in(_exalfw[56],_exalfw[57]):
        Il1l=guard.sh([NETSH,_exalfw[58],_exalfw[59],_exalfw[60],_exalfw[61],(_exalfw[62]+f"{ip}"),(_exalfw[63]+f"{ll1l}"),_exalfw[64],(_exalfw[65]+f"{ip}")])
        if Il1l.returncode:
            raise OSError(_exalfw[66])
WNDPROC=ctypes.WINFUNCTYPE(ctypes.c_ssize_t,wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM)
class WNDCLASSW(ctypes.Structure):
    _fields_=[(_exalfw[67],wintypes.UINT),(_exalfw[68],WNDPROC),(_exalfw[69],ctypes.c_int),(_exalfw[70],ctypes.c_int),(_exalfw[71],wintypes.HINSTANCE),(_exalfw[72],wintypes.HICON),(_exalfw[73],wintypes.HANDLE),(_exalfw[74],wintypes.HBRUSH),(_exalfw[75],wintypes.LPCWSTR),(_exalfw[76],wintypes.LPCWSTR)]
def device_listener(on_arrival):
    Ol1l=ctypes.WinDLL(_exalfw[77])
    lI1l=ctypes.WinDLL(_exalfw[78])
    lI1l.GetModuleHandleW.restype=wintypes.HMODULE
    Ol1l.DefWindowProcW.restype=ctypes.c_ssize_t
    Ol1l.DefWindowProcW.argtypes=[wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM]
    Ol1l.CreateWindowExW.restype=wintypes.HWND
    Ol1l.CreateWindowExW.argtypes=[wintypes.DWORD,wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.DWORD,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_int,wintypes.HWND,wintypes.HMENU,wintypes.HINSTANCE,wintypes.LPVOID]
    def proc(hwnd,msg,wparam,lparam):
        if msg==(1366^1871)and wparam==(7612292^7645060):
            on_arrival()
        return Ol1l.DefWindowProcW(hwnd,msg,wparam,lparam)
    II1l=WNDPROC(proc)
    OI1l=WNDCLASSW(lpfnWndProc=II1l,hInstance=lI1l.GetModuleHandleW(None),lpszClassName=_exalfw[79])
    Ol1l.RegisterClassW(ctypes.byref(OI1l))
    Ol1l.CreateWindowExW(0,_exalfw[79],None,0,0,0,0,0,None,None,OI1l.hInstance,None)
    msg=wintypes.MSG()
    while Ol1l.GetMessageW(ctypes.byref(msg),None,0,0)>0:
        Ol1l.DispatchMessageW(ctypes.byref(msg))
def tray_image():
    l11l=Image.new(_exalfw[80],((9102^9166),(1606^1542)),(0,0,0,0))
    d=ImageDraw.Draw(l11l)
    d.polygon([((2924^2892),(9^11)),((34^30),(204^194)),((3763^3717),(644^682)),((508^476),(333^371)),((258^264),(40^6)),((173^169),(56^54))],fill=((5746^5740),(9061^9197),(6212^6164)))
    d.line([((43^63),(329^361)),((44^49),(271^294)),((2910^2931),(1825^1846))],fill=_exalfw[81],width=(152^158))
    return l11l
class ShieldApp(procscan.ProcApp):
    def __init__(self,root,debug_ok):
        I11l=ctypes.WinDLL(_exalfw[78],use_last_error=True)
        I11l.CreateMutexW(None,False,_exalfw[82])
        if ctypes.get_last_error()==(498^325):
            messagebox.showinfo(_exalfw[83],_exalfw[84])
            sys.exit()
        self.icon,self.last_toast,self.checked=None,0,set()
        self.ui,self.device_event,self.excl_lock=queue.Queue(),threading.Event(),threading.Lock()
        super().__init__(root,debug_ok)
        self.allow={IOll[(700^699):]for IOll in EXCLUDED if IOll.startswith(_exalfw[85])}
        O11l=ttk.Frame(root,padding=((245^253),0,(60^52),(383^379)))
        O11l.pack(fill=_exalfw[86],before=self.tree)
        for text,lO1l in[(_exalfw[87],lambda:self.add_exclusion(filedialog.askopenfilename())),(_exalfw[88],lambda:self.add_exclusion(filedialog.askdirectory())),(_exalfw[89],self.show_exclusions),(_exalfw[90],self.block_selected_ip),(_exalfw[91],self.unblock_ip)]:
            ttk.Button(O11l,text=text,command=lO1l).pack(side=_exalfw[92],padx=(80^82))
        root.geometry(_exalfw[93])
        self.icon=pystray.Icon(_exalfw[94],tray_image(),_exalfw[83],pystray.Menu(pystray.MenuItem(_exalfw[95],lambda:self.ui.put(self.show),default=True),pystray.MenuItem(_exalfw[96],lambda:self.ui.put(self.quit_app))))
        self.icon.run_detached()
        root.protocol(_exalfw[97],self.hide)
        for I0Il in sorted(EXCLUDED):
            self.log(0,I0Il,_exalfw[98])
        for I0Il in sorted(defender_exclusions()):
            self.log(0,I0Il,_exalfw[99])
        if EXCLUDED:
            root.after((8324^10068),lambda:self.toast((_exalfw[100]+f"{len(EXCLUDED)}"+_exalfw[101])))
        for IO1l in(lambda:device_listener(self.device_event.set),self.drive_watch,self.sensor_watch,self.net_watch):
            threading.Thread(target=IO1l,daemon=True).start()
        self.pump()
        self.trim()
    def pump(self):
        while not self.ui.empty():
            self.ui.get()()
        self.root.after((877^933),self.pump)
    def show(self):
        self.root.deiconify()
        self.root.lift()
    def hide(self):
        self.root.withdraw()
        self.toast(_exalfw[102])
    def quit_app(self):
        self.show()
        if messagebox.askyesno(_exalfw[96],_exalfw[103]):
            self.icon.stop()
            self.root.destroy()
    def toast(self,msg):
        if self.icon:
            try:
                self.icon.notify(msg[:(2825^3059)],_exalfw[83])
            except Exception:
                pass
    def log(self,score,path,msg):
        super().log(score,path,msg)
        if score>=(17^57)and time.time()-self.last_toast>(4^7):
            self.last_toast=time.time()
            self.toast((f"{msg}"+_exalfw[104]+f"{path}"))
    def poll_asks(self):
        if not self.asks.empty():
            text,OO1l,l01l=self.asks.get()
            if OO1l is None and l01l is None:
                self.toast(text)
            else:
                self.show()
                self.root.bell()
                try:
                    I01l=OO1l if messagebox.askyesno(_exalfw[105],text)else l01l
                    if I01l:
                        I01l()
                except(OSError,psutil.Error)as IOll:
                    messagebox.showerror(_exalfw[106],str(IOll))
        self.root.after((8778^8834),self.poll_asks)
    def trim(self):
        for O01l in self.tree.get_children()[:-(248^268)]:
            self.tree.delete(O01l)
            self.items.pop(O01l,None)
        self.root.after((2402^11890),self.trim)
    def save_cache(self):
        pass
    def scan(self,path):
        score,l0ll=super().scan(path)
        if score<(1338^1374)and path.lower().endswith(SIGNABLE)and from_internet(path)and not excluded(path):
            l1ll,I0ll=signature(path)
            if l1ll==_exalfw[107]:
                score,l0ll=score+(5796^5808),l0ll+[_exalfw[108]]
            if path not in self.checked:
                self.checked.add(path)
                llOl=(_exalfw[109]+f"{I0ll}")if l1ll==_exalfw[31]else _exalfw[110]
                msg=(_exalfw[111]+f"{os.path.basename(path)}"+_exalfw[112]+f"{llOl}")
                self.log(score,path,msg)
                self.toast(msg)
        return score,l0ll
    def set_exclusions(self,items):
        global EXCLUDED
        try:
            with self.excl_lock:
                save_exclusions(items)
                EXCLUDED=set(items)
        except OSError as IOll:
            return messagebox.showerror(_exalfw[113],str(IOll))
        self.cache.clear()
    def save_allow(self):
        self.set_exclusions({IOll for IOll in EXCLUDED if not IOll.startswith(_exalfw[85])}|{_exalfw[85]+IlOl for IlOl in self.allow})
    def add_exclusion(self,path):
        if not path:
            return
        p=os.path.normcase(os.path.abspath(path))
        if too_broad(p):
            return messagebox.showwarning(_exalfw[114],_exalfw[115])
        if messagebox.askyesno(_exalfw[116],(_exalfw[117]+f"{p}"+_exalfw[118])):
            self.set_exclusions(EXCLUDED|{p})
            self.log(0,p,_exalfw[119])
            self.toast((_exalfw[120]+f"{p}"))
    def show_exclusions(self):
        OlOl=tk.Toplevel(self.root)
        OlOl.title(_exalfw[121])
        lIOl=tk.Listbox(OlOl,width=(2980^3008),selectmode=_exalfw[122])
        lIOl.pack(fill=_exalfw[123],expand=True,padx=(10^2),pady=(1947^1939))
        items=sorted(EXCLUDED)
        lIOl.insert(_exalfw[124],*items)
        def remove():
            for IIIl in reversed(lIOl.curselection()):
                IIOl=items.pop(IIIl)
                self.allow.discard(IIOl[(34^37):])
                self.set_exclusions(EXCLUDED-{IIOl})
                lIOl.delete(IIIl)
        ttk.Button(OlOl,text=_exalfw[125],command=remove).pack(pady=(4070^4078))
    def check_exclusions(self):
        with self.excl_lock:
            OIOl=load_exclusions()-EXCLUDED
            if not OIOl:
                return
            save_exclusions(EXCLUDED)
        for I0Il in OIOl:
            self.log((142^222),I0Il,_exalfw[126])
            self.asks.put(((_exalfw[127]+f"{I0Il}"+_exalfw[128]),lambda I0Il=I0Il:self.set_exclusions(EXCLUDED|{I0Il}),None))
    def drive_watch(self):
        l1Ol={p.mountpoint for p in psutil.disk_partitions()}
        while True:
            self.device_event.wait((2^1))
            self.device_event.clear()
            try:
                I1Ol={p.mountpoint for p in psutil.disk_partitions()}
                for drive in I1Ol-l1Ol:
                    self.scan_drive(drive)
                l1Ol=I1Ol
            except Exception as IOll:
                self.log(0,"",(_exalfw[129]+f"{IOll}"))
    def scan_drive(self,drive):
        self.log(0,drive,_exalfw[130])
        with os.scandir(drive)as O1Ol:
            lOOl=[(IOll,IOll.stat().st_file_attributes)for IOll in O1Ol]
        OOOl={IOll.name.lower()for IOll,IOOl in lOOl if IOll.is_dir()and IOOl&(162^160)}
        l0Ol=0
        for IOll,IOOl in lOOl:
            OIIl,I0Ol=IOll.name.lower(),IOOl&(31^29)
            if not IOll.is_file()or not(I0Ol or OIIl==_exalfw[131]or OIIl.endswith(ROOT_RISKY)):
                continue
            try:
                score,l0ll=self.scan(IOll.path)
                if OIIl==_exalfw[131]:
                    O0Ol=re.findall(_exalfw[132],guard.read_text(IOll.path))
                    if O0Ol:
                        score,l0ll=score+(31^35),l0ll+[_exalfw[133]+_exalfw[134].join(O0Ol)]
                if I0Ol and OIIl.endswith(ROOT_RISKY):
                    score,l0ll=score+(315^275),l0ll+[_exalfw[135]]
                if OIIl.endswith(_exalfw[11])and OIIl[:-(323^327)]in OOOl:
                    score,l0ll=score+(1736^1688),l0ll+[_exalfw[136]]
                l0Ol+=(4^5)
                if score>=(298^364):
                    self.block_path(IOll.path,_exalfw[137].join(l0ll))
                else:
                    self.log(score,IOll.path,_exalfw[137].join(l0ll)or _exalfw[138])
            except OSError:
                self.log(0,IOll.path,_exalfw[139])
        self.toast((_exalfw[140]+f"{l0Ol}"+_exalfw[141]+f"{drive}"))
    def sensor_watch(self):
        ll0l,Il0l=set(),defender_exclusions()
        while True:
            try:
                self.check_exclusions()
                I1Ol=devices_in_use()
                for OlIl,l1Il in I1Ol-ll0l:
                    score,Ol0l=0,_exalfw[142]
                    if os.path.isfile(l1Il):
                        l1ll,I0ll=signature(l1Il)
                        score,Ol0l=(0,I0ll)if l1ll==_exalfw[31]else((4649^4629),_exalfw[143])
                    msg=(f"{os.path.basename(l1Il)}"+_exalfw[144]+f"{OlIl}"+_exalfw[145]+f"{Ol0l}"+_exalfw[146])
                    self.log(score,l1Il,msg)
                    self.toast(msg)
                ll0l=I1Ol
                lI0l=defender_exclusions()
                for I0Il in lI0l-Il0l:
                    self.log((1339^1405),I0Il,_exalfw[147])
                Il0l=lI0l
            except Exception as IOll:
                self.log(0,"",(_exalfw[148]+f"{IOll}"))
            time.sleep((396^399))
    def net_watch(self):
        O1Il,lOIl,IOIl=load_blacklist()
        II0l,OI0l,l10l={},set(),0
        def bad_domain(d):
            I10l=d.split(_exalfw[149])
            return any(_exalfw[149].join(I10l[IIIl:])in IOIl for IIIl in range(len(I10l)-(21^20)))
        while True:
            try:
                if l10l%(585^581)==0:
                    OIll=guard.sh([POWERSHELL,_exalfw[15],_exalfw[16],_exalfw[150]]).stdout
                    for OOIl in OIll.decode(_exalfw[17],_exalfw[18]).splitlines():
                        l0Il=OOIl.split()
                        if len(l0Il)==(336^338):
                            O10l=l0Il[0].lower().rstrip(_exalfw[149])
                            II0l[l0Il[(61^60)]]=O10l
                            if bad_domain(O10l)and O10l not in OI0l:
                                OI0l.add(O10l)
                                self.log((377^325),"",(_exalfw[151]+f"{O10l}"))
                for lO0l in psutil.net_connections(_exalfw[152]):
                    if not lO0l.raddr or not lO0l.pid:
                        continue
                    ip,IO0l=lO0l.raddr.ip.removeprefix(_exalfw[153]),lO0l.raddr.port
                    if(lO0l.pid,ip)in OI0l:
                        continue
                    OI0l.add((lO0l.pid,ip))
                    try:
                        OO0l,proc=ipaddress.ip_address(ip),psutil.Process(lO0l.pid)
                        l00l,O10l=proc.exe(),II0l.get(ip,"")
                        I00l=""
                        if ip in O1Il or any(OO0l in O00l for O00l in lOIl):
                            I00l=_exalfw[154]
                        elif bad_domain(O10l):
                            I00l=(_exalfw[155]+f"{O10l}")
                        elif IO0l in MINING_PORTS and OO0l.is_global and signature(l00l)[0]!=_exalfw[31]:
                            I00l=_exalfw[156]
                        if I00l:
                            msg=(_exalfw[157]+f"{ip}"+_exalfw[158]+f"{IO0l}"+_exalfw[145]+f"{proc.name()}"+_exalfw[159]+f"{lO0l.pid}"+_exalfw[160]+f"{I00l}")
                            self.log((292^354),l00l,msg)
                            self.asks.put((msg+_exalfw[161],lambda ip=ip:block_ip(ip),None))
                    except(psutil.Error,ValueError):
                        pass
            except Exception as IOll:
                self.log(0,"",(_exalfw[162]+f"{IOll}"))
            l10l+=(87^86)
            time.sleep((347^350))
    def block_selected_ip(self):
        for O01l in self.tree.selection():
            lOll=re.match(_exalfw[163],self.tree.set(O01l,_exalfw[164]))
            if lOll and messagebox.askyesno(_exalfw[165],(_exalfw[166]+f"{lOll.group(1)}"+_exalfw[167])):
                try:
                    block_ip(lOll.group((7^6)))
                    messagebox.showinfo(_exalfw[165],_exalfw[168])
                except(OSError,ValueError)as IOll:
                    messagebox.showerror(_exalfw[169],str(IOll))
    def unblock_ip(self):
        ip=simpledialog.askstring(_exalfw[170],_exalfw[171])
        if ip:
            Il1l=guard.sh([NETSH,_exalfw[58],_exalfw[59],_exalfw[172],_exalfw[61],(_exalfw[62]+f"{ip.strip()}")])
            messagebox.showinfo(_exalfw[165],_exalfw[173]if Il1l.returncode else _exalfw[174])
def main():
    procscan.main(ShieldApp)
if __name__==_exalfw[175]:
    main()
