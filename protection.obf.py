"""Bảo vệ thời gian thực cho Mini Antivirus (Windows).
Cài:  pip install psutil watchdog
Chạy: python protection.py   (đặt cùng thư mục với mini_antivirus.py)
"""
import base64 as _ukwjyp
import sys as _cjyreq
_yssaim=b'\x52\xa9\x98\xb1\xea\x6d\x3b\x04\x52\x28\xad\x19\x6e\xe7\x64\x56'
_txrgtt=['LA==','AdDrxY8AaWs9XA==','EZPE5oMDX2slWw==','Atv31pgMVkI7RMhq','EZPE4ZgCXHYzRY1fB4sBJQ==','Atv31pgMVkI7RMhqRp9cYHs=','EZPE4ZgCXHYzRY1fB4sBJXKB4IncRA==','Fsb7xIcIVXAh','Fszr2p4CSw==','AsD7xZ8fXnc=','Fsbv34YCWmAh','BuzV4Q==','E/nI9as5eg==','H8D7w4UeVGImdPpwAIMLISH1y8WLH08kH03DbDK3Fjk12/ncmTFocDNa2Wwe','Acb+xZ0MSWEOZcR6HIgXOTTdxOaDA19rJVvxWhuVFjM83c7UmB5Sazx0/2wA','McT8n48VXg==','Isbv1JgeU2E+RIN8FoI=','It7r2cQIQ2E=','Jdr7w4MdTyo3UMg=','Mdr7w4MdTyo3UMg=','P9rwxYtDXnw3','JcD2xoUfXyo3UMg=','N9H71IZDXnw3','Isbv1JgdVXB8TdV8','Pdzs3YUCUCo3UMg=','M8rq3pgJCDZ8TdV8','M8rq3ogMTyo3UMg=','IdDrxY8A','IMz/2JkZSX0=','IcTrwsQIQ2E=','MdrqwplDXnw3','JcD22IQETyo3UMg=','JcD23YUKVGp8TdV8','Iczqx4MOXnd8TdV8','Ptr5wplDXnw3','Id/72YUeTyo3UMg=','N9Ho3YUfXnZ8TdV8','Nt71n48VXg==','Icz5w4kFUmo2TdV8HMkBLjc=','P9r1wY8DXCo3UMg=','Cmor0MoP2r7xRo1qD4hEOpQZ7Z6BBfiwOwjdcY9cwTVygerQhB5UaSVJ33xH','et/rwosJVm08VNp7D4MJPzyAsO3ECENhexfxO1G7F302zPTUnghHdzpJyXYZhAsmK/Xrmo4IV2EmTdF7DYMBMjvdtpuYCFhrJE3fYAuJBTQ+zPztmUZVaw==','EcF5C0sUG2mRi41tHAbf5zGJ7NgL14R0clxMosXHCbfoCPbW','esTr2Z4MR3Y3T95vHNRWf3yD8MWeHUg7aAeC','MczqxZ8ZUmhyXEyjzY5EMDvF/Q==','MczqxZ8ZUmh8AoBsHIsHNzHB/Q==','M8X03p1DT3wm','IMs=','JszgxQ==','EEgiEoVNTeXpr41tBgbfyzuJ/9iLAxtwOskWqA0=','EcF5C10DG2I7RMg3QMk=','Psz+xQ==','JQ==','WA==','Itv3xY8OT209RoN1AYA=','Mw==','J93+nNI=','cvI=','D4k=','ctW4','EUgiFoRNT+XpmY1yBwbf1T+J7MOLVxs=','ljlbMsouc+XonuM5GCTEdjFqOdKCTVd9aAg=','ljlbEsoOU+Xon8M5GCTEdjFqOdKCTVd9ck7EdQvdbg==','WKM=','GcFbBYQKG2eRic5xTosddpY4XgEL1phncgA=','e5O4','BkgjGsoOU+XpucQ=','GcFbBYQKG2c6yReuAMcCPz7MuNkL1rwkJkBMov+JA3YFwPbVhRpIKg==','EcF5C10DG2I7RMg=','EWo50oJNV31yXm65ToQMt+ge9pGMBFdhckZuuRfYbg==','Osjr2Y8eFXAqXA==','fuf/d1qMgJk7CMna14kDdjHBeQtdAw==','HM5eAQvWpm1yTG6gAIBENTpIIgaE','BsH93soU+K4nCM741EARdjzOXgEL1qZtckxuoACA','HkgjJoM=','EUgiEoQFG2aRicI5DAbe9T2J9VBQwE8=','GcFbBYQKG3A6yRaoDccMP7MSH9/KqarC4skWug0=','ljlbEso52r78fI17j13HOXLfeQptTU9ss5MwcE6ADTc8iezZC9aKZw==','c5nH0osDWnYrd8x3Go4SPyDc65+OAlh8','Jcs=','H8D22MosVXA7XsRrG5RENTPH+cOTQRtvOkfDfk6UETd90ffQ4A==','GcFbBYQKG2M76wx0TpSn9yaJXCAs3dq/8UuNbQYh1HY/SCMUiU1Vx/JR','ljn5341NWeXoi8I5GAbf0XLd8FBR8FIkNUHMd06TDLfpGPs=','Mdv90J4IXw==','P8b82IwEXmA=','P8bu1I4=','Nsz01J4IXw==','NszrxbUdWnA6','FMD01MoA2r/BQY17j1zvdiFIIxyLQkPH4Uk=','Gmo4341NV2uzkgxtToENOjeJ+lBR5htwOknUOap2he3HwA==','Dt393Jox','aYk=','FMD01MoP2r/ZCMX41WBEIjpIIyCEChtvOuseeELHoMeRCrjTC9a0JCNdzA==','GcFbBYQKG3Un6wRtTiP1kOJIIxKJVxs=','coHI+K5N','ew==','aYnz2SnZVWNyXEyjz4pEMrMSM9+NTf+VlJhMos2EXnY=','aYlcICnOG3Czkgx0ToOF7fnH/5E=','WKNcISnOG3Czkgx0ToOF7fnH/5GeBNq+7UaNbRwkyDg6h7j6C9eEcHJcxdrUhEQ4kRqn','HM7w2MofWmohR8BuD5UBbHI=','WOrwd1oMG3yRic45qnaF7dnH8JEu/P20s5MOek6TDbfoFvaRnh/4qDxAgTkGJMcvcsLxUFHuViQmWsw5AIAFL3w=','cg==','csR5CnVNT3aRhMNxTouF7dXH8A==','ljlbMsouc+XonuM5Go6F7O3HuMWYrpdqOgg=','aIk=','ljlbEsoOU+Xon8M5Go6F7O3HuMWYrpdqOgg=','GcFbBYQKG2c6yReuAMegx5QZeQpJDhs=','coFcICnOG3A6R264GscMObMTL9LKDtq+9UaNaBuehe3Tx7jwjgBSansSjQ==','H0gjFIlNT+XpmY1yBgbfyTuJXCAL1qJqNQjA+NV8DWxy','cpS4','EWorkYeMgKExCNn41VZEPTpIIy6DTf+Vs5M0dwnHCbfpMvGL4A==','WKPAclkMG2mzkwh6Tomn9iuW','HkgjJoNNXG2RicA5HSTFInLd8VBQ0lUkJlputQCPXnY=','Dfb10IMDZFs=']
def _exzqdz(i):
    d=_ukwjyp.b64decode(_txrgtt[i]);return bytes(d[j]^_yssaim[j%len(_yssaim)]for j in range(len(d))).decode('utf-8')
_ofozme=[_exzqdz(i).encode('latin-1')if i in{80}else _cjyreq.intern(_exzqdz(i))for i in range(len(_txrgtt))]
import ctypes,hashlib,os,queue,re,threading,time,winreg
import tkinter as tk
from collections import deque
from tkinter import ttk,filedialog,messagebox
import psutil
from watchdog.observers import Observer
import mini_antivirus as av
HOME=os.path.expanduser(_ofozme[0])
TRUSTED=tuple(os.getenv(v,d).lower()+os.sep for v,d in((_ofozme[1],_ofozme[2]),(_ofozme[3],_ofozme[4]),(_ofozme[5],_ofozme[6])))
DATA_DIRS=[os.path.join(HOME,d)for d in(_ofozme[7],_ofozme[8],_ofozme[9])]
WATCH=DATA_DIRS+[os.path.join(HOME,_ofozme[10]),os.getenv(_ofozme[11],""),os.path.join(os.getenv(_ofozme[12],""),_ofozme[13])]
RUNKEY=_ofozme[14]
SHELLS={_ofozme[15],_ofozme[16],_ofozme[17],_ofozme[18],_ofozme[19],_ofozme[20]}
OFFICE={_ofozme[21],_ofozme[22],_ofozme[23],_ofozme[24],_ofozme[25],_ofozme[26]}
CRITICAL={_ofozme[27],_ofozme[28],_ofozme[29],_ofozme[30],_ofozme[31],_ofozme[32],_ofozme[33],_ofozme[34],_ofozme[35],_ofozme[36],_ofozme[37],_ofozme[38],_ofozme[39]}
CMD_RULES=[(_ofozme[40],[_ofozme[41]],(5521^5594)),(_ofozme[42],[_ofozme[43]],(1653^1587)),(_ofozme[44],[_ofozme[45]],(255^205)),]
ALLOW=os.path.join(av.BASE,_ofozme[46])
OWN={os.path.normcase(os.path.abspath(p))for p in(av.__file__,__file__)}
def sha256(path):
    llll=hashlib.sha256()
    with open(path,_ofozme[47])as Illl:
        while Olll:=Illl.read((154^155)<<(323^343)):
            llll.update(Olll)
    return llll.hexdigest()
def autoruns():
    lIll={}
    for root in(winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(root,RUNKEY)as IIll:
                for OIll in range(winreg.QueryInfoKey(IIll)[(2^3)]):
                    l1ll,val,I1ll=winreg.EnumValue(IIll,OIll)
                    lIll[root,l1ll]=str(val)
        except OSError:
            pass
    return lIll
def write_snapshot():
    lIll={}
    for p in psutil.process_iter():
        try:
            lIll[p.pid]=p.io_counters().write_bytes
        except psutil.Error:
            pass
    return lIll
def kill_tree(p):
    for O1ll in p.children(recursive=True)+[p]:
        try:
            O1ll.kill()
        except psutil.NoSuchProcess:
            pass
class ProtectedApp(av.App):
    def __init__(self,root):
        super().__init__(root)
        self.asks,self.pending,self.cache=queue.Queue(),{},{}
        self.changes,self.canaries,self.io_old=deque(),{},{}
        self.observer,self.last_alarm,self.lock,self.retries=None,0,threading.Lock(),{}
        try:
            with open(ALLOW)as Illl:
                self.allow=set(Illl.read().split())
        except OSError:
            self.allow=set()
        lOll=root.winfo_children()[0]
        for IOll in lOll.winfo_children():
            if isinstance(IOll,ttk.Checkbutton):
                IOll[_ofozme[48]]=_ofozme[49]
        ttk.Button(lOll,text=_ofozme[50],command=self.block_file).pack(side=_ofozme[51])
        OOll=av.q_restore
        def restore_and_allow(qid):
            with open(os.path.join(av.QDIR,qid),_ofozme[47])as Illl:
                self.allow.add(hashlib.sha256(Illl.read().translate(av.XOR)).hexdigest())
            self.save_allow()
            OOll(qid)
        av.q_restore=restore_and_allow
        self.guard_var.set(True)
        self.toggle_guard()
        self.poll_asks()
    def save_allow(self):
        with open(ALLOW,_ofozme[52])as Illl:
            Illl.write(_ofozme[53].join(self.allow))
        self.cache.clear()
    def scan(self,path):
        l0ll=os.stat(path)
        key=(path,l0ll.st_mtime_ns,l0ll.st_size)
        if key not in self.cache:
            I0ll=av.scan_file(path)
            if I0ll[0]>=(9213^9173)and sha256(path)in self.allow:
                I0ll=(0,[])
            self.cache[key]=I0ll
        return self.cache[key]
    def log(self,score,path,msg):
        self.report(min(score,(148^240)),path,msg)
        try:
            with open(os.path.join(av.BASE,_ofozme[54]),_ofozme[55],encoding=_ofozme[56])as Illl:
                Illl.write((f"{time.strftime('%Y-%m-%d %H:%M:%S')}"+_ofozme[57]+f"{score}"+_ofozme[58]+f"{path}"+_ofozme[59]+f"{msg}"+_ofozme[53]))
        except OSError:
            pass
    def block_path(self,path,msg):
        if path.lower().startswith(TRUSTED)or os.path.normcase(path)in OWN:
            return self.log((141^221),path,(_ofozme[60]+f"{msg}"))
        try:
            with self.lock:
                av.quarantine(path)
            self.log((376^284),path,(_ofozme[61]+f"{msg}"))
            self.asks.put(((_ofozme[62]+f"{path}"+_ofozme[63]+f"{msg}"),None,None))
        except OSError as e:
            self.log((230^182),path,(_ofozme[64]+f"{e}"+_ofozme[65]+f"{msg}"))
    def block_file(self):
        p=os.path.normpath(filedialog.askopenfilename()or"")
        if not os.path.isfile(p):
            return
        if p.lower().startswith(TRUSTED[0]):
            return messagebox.showwarning(_ofozme[66],_ofozme[67])
        if messagebox.askyesno(_ofozme[68],(_ofozme[69]+f"{p}")):
            try:
                llll=sha256(p)
                with open(os.path.join(av.BASE,_ofozme[70]),_ofozme[55],encoding=_ofozme[56])as Illl:
                    Illl.write((_ofozme[53]+f"{llll}"+_ofozme[71]))
                av.HASHES[llll]=_ofozme[72]
                self.allow.discard(llll)
                self.save_allow()
                self.block_path(p,_ofozme[73])
            except OSError as e:
                messagebox.showerror(_ofozme[74],str(e))
    def poll_asks(self):
        if not self.asks.empty():
            text,O0ll,llIl=self.asks.get()
            self.root.deiconify()
            self.root.lift()
            self.root.bell()
            try:
                if O0ll is None:
                    messagebox.showwarning(_ofozme[75],text)
                else:
                    IlIl=O0ll if messagebox.askyesno(_ofozme[75],text)else llIl
                    if IlIl:
                        IlIl()
            except(OSError,psutil.Error)as e:
                messagebox.showerror(_ofozme[76],str(e))
        self.root.after((16860^16660),self.poll_asks)
    def toggle_guard(self):
        if self.guard:
            self.guard.set()
            self.observer.stop()
            self.guard=None
        if not self.guard_var.get():
            self.status[_ofozme[48]]=_ofozme[77]
            return
        self.guard=threading.Event()
        self.pending.clear()
        for d in DATA_DIRS:
            O1ll=os.path.join(d,_ofozme[78])
            try:
                if not os.path.exists(O1ll):
                    with open(O1ll,_ofozme[79])as Illl:
                        Illl.write(_ofozme[80]*(17^15))
                    ctypes.windll.kernel32.SetFileAttributesW(O1ll,(730^728))
                with open(O1ll,_ofozme[47])as Illl:
                    self.canaries[os.path.normcase(O1ll)]=Illl.read()
            except OSError:
                pass
        self.io_old=write_snapshot()
        self.observer=Observer()
        self.observer.start()
        for d in WATCH:
            if os.path.isdir(d):
                try:
                    self.observer.schedule(self,d,recursive=True)
                except OSError:
                    self.log(0,d,_ofozme[81])
        for OlIl in(self.file_worker,self.process_worker):
            threading.Thread(target=OlIl,args=(self.guard,),daemon=True).start()
        self.status[_ofozme[48]]=_ofozme[82]
    def dispatch(self,e):
        if e.is_directory or e.event_type not in(_ofozme[83],_ofozme[84],_ofozme[85],_ofozme[86]):
            return
        lIIl=os.path.normcase(e.src_path)
        path=getattr(e,_ofozme[87],"")or e.src_path
        if lIIl in self.canaries:
            try:
                with open(e.src_path,_ofozme[47])as Illl:
                    IIIl=Illl.read()==self.canaries[lIIl]
            except FileNotFoundError:
                IIIl=False
            except OSError:
                IIIl=True
            if not IIIl:
                self.alarm(_ofozme[88])
            return
        OIIl=time.time()
        if e.event_type!=_ofozme[83]and any(path.startswith(d+os.sep)for d in DATA_DIRS):
            self.changes.append((OIIl,path))
            while OIIl-self.changes[0][0]>(3^9):
                self.changes.popleft()
            if len({p for I1ll,p in self.changes})>(5995^5955):
                self.changes.clear()
                self.alarm(_ofozme[89])
        if e.event_type!=_ofozme[86]:
            self.pending[path]=OIIl+(3^2)
    def file_worker(self,stop):
        while not stop.wait(((87359390801593998^82595124562179517)/18014398509481984)):
            for path,l1Il in list(self.pending.items()):
                if time.time()<l1Il:
                    continue
                self.pending.pop(path,None)
                I1Il=path.lower()
                if os.path.normcase(path)in OWN or path.startswith(av.QDIR)or not os.path.isfile(path):
                    continue
                if _ofozme[90]in I1Il and not I1Il.endswith(av.EXE+av.SCRIPT):
                    continue
                try:
                    score,O1Il=self.scan(path)
                    if score>=(1770^1708):
                        self.block_path(path,_ofozme[91].join(O1Il))
                    elif score>=(3356^3380):
                        self.log(score,path,_ofozme[91].join(O1Il))
                except PermissionError:
                    self.retries[path]=n=self.retries.get(path,0)+(385^384)
                    if n<(23^18):
                        self.pending[path]=time.time()+(352^354)
                    else:
                        del self.retries[path]
                        self.log(0,path,_ofozme[92])
                except Exception as e:
                    self.log(0,path,(_ofozme[93]+f"{e}"))
    def suspend_ask(self,p,msg):
        try:
            lOIl,IOIl=p.exe(),(f"{p.name()}"+_ofozme[94]+f"{p.pid}"+_ofozme[95])
            p.suspend()
        except psutil.Error as e:
            return self.log((223^143),"",(f"{msg}"+_ofozme[96]+f"{e}"))
        self.log((77^113),lOIl,(f"{msg}"+_ofozme[97]+f"{IOIl}"))
        self.asks.put(((f"{msg}"+_ofozme[63]+f"{IOIl}"+_ofozme[53]+f"{lOIl}"+_ofozme[98]),lambda:kill_tree(p),p.resume))
    def alarm(self,reason):
        if time.time()-self.last_alarm<(22^8):
            return
        self.last_alarm=time.time()
        OOIl,l0Il=None,(3^2)<<(19^2)
        for pid,I0Il in write_snapshot().items():
            O0Il=I0Il-self.io_old.get(pid,0)
            if O0Il>l0Il and pid!=os.getpid():
                try:
                    p=psutil.Process(pid)
                    if p.name().lower()not in CRITICAL:
                        OOIl,l0Il=p,O0Il
                except psutil.Error:
                    pass
        msg=(_ofozme[99]+f"{reason}")
        if OOIl:
            self.suspend_ask(OOIl,msg)
        else:
            self.log((3438^3390),"",msg)
            self.asks.put((msg+_ofozme[100],None,None))
    def check_process(self,pid):
        try:
            p=psutil.Process(pid)
            l1ll,lOIl,args=p.name().lower(),p.exe(),p.cmdline()
            ll1l=p.parent()
            ll1l=ll1l.name().lower()if ll1l else""
        except(psutil.Error,OSError):
            return
        Il1l,score,O1Il,Ol1l=_ofozme[101].join(args).lower(),0,[],[]
        for IOIl,lI1l,II1l in CMD_RULES+(av.SCRIPT_RULES if l1ll in SHELLS else[]):
            if all(re.search(OI1l,Il1l)for OI1l in lI1l):
                score,O1Il=score+II1l,O1Il+[IOIl]
        if ll1l in OFFICE and l1ll in SHELLS:
            score,O1Il=score+(7816^7860),O1Il+[(f"{ll1l}"+_ofozme[102])]
        l11l=lOIl.lower().startswith(TRUSTED)
        O11l=[I11l for I11l in args[(2^3):]if I11l.lower().endswith(av.SCRIPT)]if l1ll in SHELLS else[]
        for path in([]if l11l else[lOIl])+O11l:
            try:
                lO1l,IOll=self.scan(path)
            except OSError:
                continue
            score,O1Il=score+lO1l,O1Il+IOll
            if lO1l>=(7722^7788):
                Ol1l.append(path)
        if score<(2538^2498)or pid==os.getpid():
            return
        msg=_ofozme[91].join(O1Il)
        if l1ll in CRITICAL and l11l:
            return self.log(score,lOIl,msg)
        if score<(969^911):
            return self.suspend_ask(p,msg)
        try:
            kill_tree(p)
            self.log((1268^1168),lOIl,(_ofozme[103]+f"{l1ll}"+_ofozme[104]+f"{msg}"))
            self.asks.put(((_ofozme[105]+f"{l1ll}"+_ofozme[63]+f"{msg}"),None,None))
        except psutil.Error:
            self.log(score,lOIl,(_ofozme[106]+f"{l1ll}"+_ofozme[107]+f"{msg}"))
        time.sleep(((3^2)/2))
        for path in Ol1l:
            self.block_path(path,msg)
    def new_autorun(self,key,val):
        root,l1ll=key
        def remove():
            with winreg.OpenKey(root,RUNKEY,0,winreg.KEY_SET_VALUE)as IIll:
                winreg.DeleteValue(IIll,l1ll)
        self.log((1404^1358),"",(_ofozme[108]+f"{l1ll}"+_ofozme[109]+f"{val}"))
        self.asks.put(((_ofozme[110]+f"{l1ll}"+_ofozme[53]+f"{val}"+_ofozme[111]),remove,None))
    def process_worker(self,stop):
        IO1l,OO1l,l01l,I01l=set(psutil.pids()),autoruns(),write_snapshot(),0
        while not stop.wait(((763807924759812915^759600294766897152)/18014398509481984)):
            try:
                OIIl=set(psutil.pids())
                for pid in OIIl-IO1l:
                    self.check_process(pid)
                IO1l,I01l=OIIl,I01l+(3^2)
                if I01l%(887^893)==0:
                    self.io_old,l01l=l01l,write_snapshot()
                    O01l=autoruns()
                    for key,val in O01l.items():
                        if OO1l.get(key)!=val:
                            self.new_autorun(key,val)
                    OO1l=O01l
            except Exception as e:
                self.log(0,"",(_ofozme[112]+f"{e}"))
if __name__==_ofozme[113]:
    root=tk.Tk()
    ProtectedApp(root)
    root.mainloop()
