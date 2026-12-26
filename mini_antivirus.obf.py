"""Mini Antivirus: engine tự viết, chỉ dùng thư viện chuẩn Python 3.9+.
Chạy: python mini_antivirus.py
Thêm SHA-256 mã độc vào hashes.txt (cạnh file này), mỗi dòng: hash hoặc hash,tên
"""
import base64 as _wlgiqk
import sys as _lbxfwy
_kbnsid=b'\x45\x22\x83\xc1\x2d\x51\xc1\x46\x6d\x16\x93\xd6\x9c\x26\xa0\x3d'
_wxlskc=['I1Dsu0g/','NFfis0w/tS8Dcw==','LEznpFV/qzUCeA==','a0f7pA==','a0bvrQ==','a1Hgsw==','a0HsrA==','a1Lqpw==','a1H6sg==','a1Lw8A==','a0DitQ==','a0HupQ==','a1Thsg==','a0jw','a0r3oA==','a1Xwpw==','dxW2oB1j8CQPcPHgqB6ZWHAW5/UaYPl/VHCksv4fxAxzFLCnTmf4cwh1obD5FMEPJha28hUwoCQLIKbn+kKQWw==','AGvAgH98lSMeYg==','LUPwqUgi7zIVYg==','MFbl7BU=','LEXtrl80','HhKu+Ex8pwdAUM6tqhLd','DUPwqQ2VUKfWj/D29McanCw=','BHLK4Uo5qGYdflB78QaIViBb765KNqQ0RA==','Fkf3lkQ/pSkaZdu5803lRQ==','Akf3gF4oryUmc+qF6EfUWA==','Akf3ikgokjIMYvY=','Akf3h0IjpCEfeea4+HHJUyFN9A==','BHLK4Vk4AuwANv4VPwbW/uVNo7VEsHv5AzbnpF+KzlU=','E0vxtVgwrQcBevy12V4=','ElDqtUgBsykOc+Cl0UPNUjdb','BlDmoFk0kyMAeeezyE7SWCRG','gbJieqAy4SKMrTz28E9BhsJXo7Vfkm0oBTb3o+XHG7oxDfUCgA==','CU3kqENxhScZdw==','KU3kqEMi7yweef0=','MkPvrUgl7yIMYg==','GWXsrko9pBoufuG58UP8aDZH8eFpMLUn','AsM4bERxpafWubO69ccbujAC8rRMcYUvHnX8pPgJ9FgpR+SzTDw=','IUvwokIjpWgOef75/VbJEjJH4alCPqo1','JFLq71k0rSMKZPK7sknSWmpA7LU=','FU30pF8CqSMBerO7X4WAVYaR4g==','aEerr04tryUCcvay/0nNUCRM5+gSDbJtNle+jP0L2g1oG6juEAy6cl067g==','EcM5YkRxpy8Bc7OkfZ0zVGVW6yCW4KJmGX76','IU30r0E+oCIeYuG/8kHcWSpV7a1CMKUgBHr2qvVI1lIuR662SDOzIxxj9qXoWvxfLFXxnU8toy8ZZfKy8U/OQTBQ76JMMqkj','GUDqpFUNozoEeOW590ONWD1S8aReIqgpA2rgov1U1BA1UOyiSCKyOhpl8KT1VtRha1HrpEE9','Aktie4444SuutbO0/VXFC3EC8SCWwqhmDn5ybD1f','I1DsrE8wsiNbIuCi7k/OWg==','GUDqpFUNozoEeOW590ONWD1S8aReIqgpAw==','HeEwoA0zIPzOeLOl/UmAUYOS9uEFI6AoHnn+of1UxRQ=','M1HwoEk8qCgxZbiy+UrFSSB+8OpeOaAiAmHgqutLyV4ZUaiyRTClKRp1/KbletMWIUfvpFk0','EcM5bll+r4XENsS/8kLPSjYCx6RLNK8iCGQ=','IUvwoE89pDQId/+i9UvFUCpM6rVCI6goCmrysvgLzU01UOanSCOkKA5zz6W3C8VFJk72skQ+rw==','B2vNhXIQggUoRcCf3m/sdBF73JJoA5cPLlM=','B2vNhXIVhBAkVdaJ3WLtdAs=','F2fChXICjBU=','F2fAhGQHhBk+W8A=','FmfNhXICjBU=','F2fChXISgAohSd+Z2w==','F2fChXISjgg5V9CCzw==','F2fAjn8Vngc4UtqZ','BmPOhH8Q','BGHAhH4CngAkWNaJ0GnjfBFrzI8=','FnvQlWgcngchU8GCw3HpcwFt1A==','F2fSlGgClRkkWMCC3WrsYhVjwIpsFoQV','eWs=','FWeDwQ==','eWo=','EHLb','a0PwsUwyqg==','a1brpEA4pSc=','a1TusQ==','E+E6r0pxrIXONuU3J43BHSJK6uFbsHrtDDbwvn2cAUQ=','B8M4Sg2VUIXeePT2++UTVGUK86BOOqQ0RA==','BsM5ZFhxtTSurPD2zGOAX6SYJrUNJamA3fcoS/JB','AEz3s0IhuGYOd/z2tEhjlCsN7gKOcamF3ne6','MFbl7BxnrSM=','BEzns0I4pQsMePqw+VXUEz1P7w==','CEPtqEs0sjJNenJtB0iAX6SYJrUNJamA3fcoS/JB','FFf6IJbQr2YDfnJsPV+AXqSYIKwXcQ==','aQI=','N0A=','DkpierYh4SUF9yh5vE1jgH8C','ag==','GQ==','GQyrsUk3vSICdevp4F7MTj0d/6tdNP4hEWb9seBS2Ek5T/P1USuoNkRK4PzACIhYPUf/sk4jvSQMYu+18ULcXipP/7FEN70wD2XvvO9a0E50C6c=','gbL2Apk44SAEevb2+09Bh+YC7iCX8K5mRdICo1+SyR0u4SqxBA==','p6It','DuE+4VmwevdN0gI3JoXPHSZK6iCW0LRmGdU5uLxAyVEg','CHg=','A0vvpA0yqafXt+r2+09Bh+YC5yCX8K8hTdICo1+SyR0uSkBgTg==','MFbl7Bxn','hp1Afw==','hpxAfg==','a0Pzqg==','BHLI4UGwetEENvu5fZwXXmVBYnq8cbWFwXj79vDlAFBlSmJ6oj+m','GUPzsUkwtScxevy1/Ur8SSBP850=','Bkpie4wo4TKMrTj26E5mjWVPYnqIMuESCHvj','C2XWmA0ZiKfWlN4=','C0XrqA0/pqfWiw==','EUpAdUM24TIEeA==','BnDGgHkUnggiScSf0mLvag==','DkpAdUM24YL89yhb/wZkrIOSYnqOMuEgBHr2','ZQ==','GVbmrF0N','GVfwpF8inTYYdP+//3o=','E8M4Sg0ls4XANldHX4fOWmVM5CCWzA==','NU30pF8iqSMBeu+h70XSVDVW/6xeObUnEXXgte5P0Ek=','DkpierI44SUF9yl35QbRSCQC97Pu/a8uTWXwpPVW1A==','fwI=','K1Y=','Dktieq484TIfd7Ol7F/XXDdHo6JFsHrPTX5ybQsG1E+kmSDhejivIgJh4A==','Fk3ltVowsyMxW/q17knTUiNW35ZEP6UpGmXPlelU0lgrVtWkXyKoKQM=','F1ft','F1ftjkMypA==','GVGp4wUKn2QwPbr04HrTF20Mqf5xf+kjFXPvtP1S3F4oRv+3TyK9LB5q46WtWtNeNwuq','EcM4cA06qafWifr2WLdBhtxM5OE=','BHLThWwFgA==','CEvgs0IiriAZSsS/8kLPSjZ+0LVMI7VmIHP9o8B20lIiUOKsXg2SMgxk56Ps','IUfwqlk+sWgEePo=','EUpFcQ08IP3IdbOF6EfSSTBS','K0f3slkwtQ==','aEPtrg==','EWHT','dQyz7x1/8Q==','dBC07w==','Hhi5','NU30pF8iqSMBeg==','aGzskV8+py8Bcw==','aGHsrEAwryI=','FVDsokgisg8J','DsM5fllxr6fWh/r28ccanCtFow==','ZQrTiGlx','bA==','AFrmolgloCQBc8O36E4=','DkpAdUM24S0E9yhV8QbUTyQCR1Dr4SD9znWzovXHGoIrAvez7v2vLlc2','FlvwtUg8kykCYg==','BhjflkQ/pSkaZQ==','FlvwtUg88nQxcuG/6kPSThlH96JxOa41GWU=','Zg==','KU3goEE5rjUZ','KEvgs0IiriAZauS/8kLPSjZX86VMJaQ6Cnn8sfBD3FskQeajQj6qOg93/b3gUMlPMFH3rlkwrToPffKg4E3BTjVH8bJGKA==','A0vvpA05rjUZZbO19FPZ3P6h7eFFl3Gn1o39saYG','Mg==','MkA=','gbJAYg0yAvVNcPq6+QbD/vxM5OFZkmsoTfcoSbxQQYbOAvez7vzhJai/','CEvtqA0QrzIEYPqk6VU=','fBezuRhh8Q==','PQ==','FFdAaFlxpy8Bcw==','FFdAaFlxtS6rprO7fZ0FXg==','Dktieq484TIfd7Ol7F/XXDdH','AcM4akM24TcY1Tqi','BuEiokVxrT9Ne3JtOUWAXi3DOExD','Dkrs4U6SYCUFNv+v','KUfltQ==','BkPtqQ0lqYDdNv43J4PDHQFN9K9BPqAiHg==','KVQ=','NkHss0g=','NUP3qQ==','Mkr6','LUfipUQ/pjU=','CMM4aE5xBdeMrQo=','gbLqIJbSrA==','gbJierw44TKrpnJtP0jH','CeE+4Uk+','ZkCz8R1j8Q==','Zhvi9E9h8Q==','J033qQ==','FsM5dENxsoXNePQ=','LUv3','NlbitVgi','MUf7tQ==','IEzn','gbLir0pxo6fXu/0=','DeEguA2VUKfWtfr28OAQ3P6B9+FcJALvGTb7v32dJ1NlVmJ7jDjhPgJ49Pg=','gbLir0pxsDOuv+f4sgg=','gbJAYg01IP3GePQ=','CcM4VkRr4Q==','FFdAaFlxuSkDcb32105jiStFo6Lu4uEirqT9sbxFQYfmTOvhT5JgKU149L5Yj8EdKeEj4U45B/YMNuO+X4fUHS1LYnqqP+Ehrrq9','fgI=','gbJAYg0gtIXEYrM=','HU3tphdx','ZUTqrUh94Q==','ZUFie44/qWYP1TK5sAY=','ZUTqrUhxo6fWnbO99OUTXGkC','ZUTqrUhxrafWgfo=','Ow==','AU30r0E+oCIe','gbJAYg06qKfWlf726FTBHSNL76QNPCD99n+p9g==','BuEiokVxrT8=','BuEiokVxrT9NcPq6+QbO/uVbvMs=','DkpAdUM24SWut/C+vErZHYGzRXHM6mIl','HeEiog0/qafXu/0=','EUpiepwy4S4E9yhR8gbW3P656uFLOK0jTdICFT8Gw1WkmQ6vEg==','CcM4VkQ=','DkpAdURxsS6MrTa1','HeEwoA0nBe8DfrOg9ccbuCs=','Gn3uoEQ/nhk=']
def _bjwntx(i):
    d=_wlgiqk.b64decode(_wxlskc[i]);return bytes(d[j]^_kbnsid[j%len(_kbnsid)]for j in range(len(d))).decode('utf-8')
_xqnefk=[_bjwntx(i).encode('latin-1')if i in{24,25,26,27,29,30,31,33,34,35,36,38,39,65,67,68,69,70,88,91,92}else _lbxfwy.intern(_bjwntx(i))for i in range(len(_wxlskc))]
import csv,hashlib,io,json,math,os,queue,re,struct,subprocess,sys,threading,time,uuid,zipfile
import tkinter as tk
from tkinter import ttk,filedialog,messagebox
from collections import Counter
BASE=os.path.dirname(sys.executable if getattr(sys,_xqnefk[0],False)else os.path.abspath(__file__))
QDIR=os.path.join(BASE,_xqnefk[1])
QINDEX=os.path.join(QDIR,_xqnefk[2])
XOR=bytes(i^(1866^2031)for i in range((5050^4794)))
EXE=(_xqnefk[3],_xqnefk[4],_xqnefk[5],_xqnefk[6],_xqnefk[7],_xqnefk[8])
SCRIPT=(_xqnefk[9],_xqnefk[10],_xqnefk[11],_xqnefk[12],_xqnefk[13],_xqnefk[14],_xqnefk[15])
def load_hashes():
    llll={_xqnefk[16]:_xqnefk[17]}
    try:
        with open(os.path.join(BASE,_xqnefk[18]),encoding=_xqnefk[19],errors=_xqnefk[20])as Illl:
            for Olll in csv.reader(Illl):
                if Olll and re.fullmatch(_xqnefk[21],Olll[0].strip()):
                    llll[Olll[0].strip().lower()]=Olll[(58^59)]if len(Olll)>(63^62)else _xqnefk[22]
    except OSError:
        pass
    return llll
HASHES=load_hashes()
PE_RULES=[(_xqnefk[23],[_xqnefk[24],_xqnefk[25],_xqnefk[26],_xqnefk[27]],(380^383),(639^609)),(_xqnefk[28],[_xqnefk[29],_xqnefk[30],_xqnefk[31]],(12^14),(511^471)),(_xqnefk[32],[_xqnefk[33],_xqnefk[34],_xqnefk[35],_xqnefk[36]],(26^24),(977^1010)),(_xqnefk[37],[_xqnefk[38],_xqnefk[39]],(5^4),(310^296)),]
SCRIPT_RULES=[(_xqnefk[40],[_xqnefk[41]],(44^30)),(_xqnefk[42],[_xqnefk[43],_xqnefk[44]],(14887^14858)),(_xqnefk[45],[_xqnefk[46],_xqnefk[47]],(67^110)),(_xqnefk[48],[_xqnefk[49]],(13238^13309)),(_xqnefk[50],[_xqnefk[51]],(2813^2762)),]
APK_PERMS={_xqnefk[52]:(1790^1760),_xqnefk[53]:(3^23),_xqnefk[54]:(22^25),_xqnefk[55]:(120^119),_xqnefk[56]:(721^731),_xqnefk[57]:(10^5),_xqnefk[58]:(1850^1855),_xqnefk[59]:(19^25),_xqnefk[60]:(10^15),_xqnefk[61]:(98^103),_xqnefk[62]:(2493^2487),_xqnefk[63]:(418^424)}
def entropy(d):
    return-sum(lIll/len(d)*math.log2(lIll/len(d))for lIll in Counter(d).values())if d else 0
def check_pe(d):
    score,why=0,[]
    try:
        IIll=struct.unpack_from(_xqnefk[64],d,(1048^1060))[0]
        if d[IIll:IIll+(43^47)]==_xqnefk[65]:
            OIll=struct.unpack_from(_xqnefk[66],d,IIll+(3^5))[0]
            start=IIll+(283^259)+struct.unpack_from(_xqnefk[66],d,IIll+(1237^1217))[0]
            l1ll=lOll=False
            for i in range(min(OIll,(5114^5018))):
                I1ll=start+i*(208^248)
                O1ll=struct.unpack_from(_xqnefk[64],d,I1ll+(349^377))[0]
                l1ll|=bool(O1ll&(59383383001^57235899353)and O1ll&(37144105703^36607234791))
                lOll|=d[I1ll:I1ll+(412^404)].startswith((_xqnefk[67],_xqnefk[68],_xqnefk[69],_xqnefk[70]))
            if l1ll:score,why=score+(1494^1487),why+[_xqnefk[71]]
            if lOll:score,why=score+(135^147),why+[_xqnefk[72]]
    except struct.error:
        score,why=(77^66),[_xqnefk[73]]
    if entropy(d)>((683715780903430162^676040417667392735)/1125899906842624):
        score,why=score+(103^115),why+[_xqnefk[74]]
    for IOll,OOll,l0ll,I0ll in PE_RULES:
        if sum(O0ll in d or O0ll.decode().encode(_xqnefk[75])in d for O0ll in OOll)>=l0ll:
            score,why=score+I0ll,why+[IOll]
    return score,why
def check_apk(path):
    with zipfile.ZipFile(path)as llIl:
        IlIl=llIl.getinfo(_xqnefk[76])
        if IlIl.file_size>(22076992^29903040):
            return(4852^4828),[_xqnefk[77]]
        OlIl=llIl.read(IlIl)
    IIIl=[lIIl for lIIl in APK_PERMS if lIIl.encode()in OlIl or lIIl.encode(_xqnefk[75])in OlIl]
    return sum(APK_PERMS[lIIl]for lIIl in IIIl),([_xqnefk[78]+_xqnefk[79].join(IIIl)]if IIIl else[])
def scan_file(path):
    """Trả về (điểm, danh sách lý do). >=70 nguy hiểm, >=40 nghi ngờ."""
    OIIl,l1Il=hashlib.sha256(),b""
    with open(path,_xqnefk[80])as Illl:
        while I1Il:=Illl.read((85^84)<<(946^934)):
            OIIl.update(I1Il)
            if len(l1Il)<(163^169)<<(180^160):
                l1Il+=I1Il
    if OIIl.hexdigest()in HASHES:
        return(15902^15994),[_xqnefk[81]+HASHES[OIIl.hexdigest()]]
    IOll,O1Il=os.path.basename(path).lower(),path.lower().replace(_xqnefk[82],_xqnefk[83])
    lOIl=os.path.splitext(IOll)[(3^2)]
    score,why=0,[]
    if re.search(_xqnefk[84],IOll):
        score,why=(99^81),[_xqnefk[85]]
    if _xqnefk[86]in IOll:
        score,why=score+(257^327),why+[_xqnefk[87]]
    IOIl=(0,[])
    if l1Il.startswith(_xqnefk[88]):
        IOIl=check_pe(l1Il)
        if lOIl not in EXE:
            score,why=score+(188^162),why+[_xqnefk[89]]
    elif lOIl in SCRIPT:
        OOIl=_xqnefk[90]if l1Il[:(4^6)]in(_xqnefk[91],_xqnefk[92])else _xqnefk[19]
        text=l1Il.decode(OOIl,errors=_xqnefk[20]).lower()
        for label,l0Il,I0ll in SCRIPT_RULES:
            if all(re.search(lIIl,text)for lIIl in l0Il):
                score,why=score+I0ll,why+[label]
    elif lOIl==_xqnefk[93]:
        try:
            IOIl=check_apk(path)
        except(zipfile.BadZipFile,KeyError,RuntimeError,NotImplementedError):
            IOIl=((188^148),[_xqnefk[94]])
    score,why=score+IOIl[0],why+IOIl[(106^107)]
    if lOIl in EXE+SCRIPT and _xqnefk[95]in O1Il:
        score,why=score+(494^481),why+[_xqnefk[96]]
    return min(score,(187^223)),why
def level(score):
    return _xqnefk[97]if score>=(32235^32173)else _xqnefk[98]if score>=(194^234)else _xqnefk[99]
def run(cmd):
    return subprocess.run(cmd,capture_output=True,timeout=(1012^968),creationflags=getattr(subprocess,_xqnefk[100],0)).stdout.decode(_xqnefk[19],_xqnefk[20])
def inspect(label,path,detail,report):
    score,why=0,[]
    if path and os.path.isfile(path):
        try:
            score,why=scan_file(path)
        except OSError:
            why=[_xqnefk[101]]
    O1Il=(path+_xqnefk[102]+detail).lower()
    if _xqnefk[103]in O1Il or _xqnefk[104]in O1Il:
        score,why=score+(952^934),why+[_xqnefk[105]]
    if re.search(_xqnefk[106],detail.lower()):
        score,why=score+(879^881),why+[_xqnefk[107]]
    report(min(score,(1412^1504)),path,(f"{label}"+_xqnefk[108]+f"{'; '.join(why) or detail}"))
def spyware_check(report):
    if os.name!=_xqnefk[109]:
        return report(0,"",_xqnefk[110])
    import winreg
    I0Il=_xqnefk[111]
    for root in(winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE):
        for O0Il in(_xqnefk[112],_xqnefk[113]):
            try:
                with winreg.OpenKey(root,I0Il+_xqnefk[83]+O0Il)as O0ll:
                    for i in range(winreg.QueryInfoKey(O0ll)[(8^9)]):
                        IOll,ll1l,Il1l=winreg.EnumValue(O0ll,i)
                        cmd=os.path.expandvars(str(ll1l))
                        OlIl=re.match(_xqnefk[114],cmd,re.I)
                        inspect(_xqnefk[115]+IOll,(OlIl.group((160^161))or OlIl.group((193^195)))if OlIl else"",cmd,report)
            except OSError:
                pass
    Ol1l=os.path.join(os.getenv(_xqnefk[116],""),_xqnefk[117])
    if os.path.isdir(Ol1l):
        for Illl in os.listdir(Ol1l):
            if Illl.lower()!=_xqnefk[118]:
                inspect(_xqnefk[119],os.path.join(Ol1l,Illl),Illl,report)
    try:
        lI1l={}
        for II1l in run([_xqnefk[120],_xqnefk[121]]).splitlines():
            lIIl=II1l.split()
            if len(lIIl)==(943^938)and lIIl[0]==_xqnefk[122]and not lIIl[(11^9)].startswith((_xqnefk[123],_xqnefk[124],_xqnefk[125])):
                lI1l.setdefault(int(lIIl[(60^56)]),set()).add(lIIl[(8^10)])
        OI1l=json.loads(run([_xqnefk[126],_xqnefk[127],_xqnefk[128],"[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-CimInstance Win32_Process | ""Select ProcessId,Name,ExecutablePath | ConvertTo-Json"]))
        for l11l in OI1l if isinstance(OI1l,list)else[OI1l]:
            if l11l[_xqnefk[129]]in lI1l:
                inspect((_xqnefk[130]+f"{l11l['Name']}"+_xqnefk[131]+f"{l11l['ProcessId']}"+_xqnefk[132]),l11l[_xqnefk[133]]or"",_xqnefk[79].join(sorted(lI1l[l11l[_xqnefk[129]]])[:(8^11)]),report)
    except(OSError,ValueError,subprocess.SubprocessError)as I11l:
        report(0,"",(_xqnefk[134]+f"{I11l}"))
    O11l=os.path.join(os.getenv(_xqnefk[135],_xqnefk[136]),_xqnefk[137])
    try:
        with open(O11l,errors=_xqnefk[20])as Illl:
            for II1l in Illl:
                lIIl=II1l.split(_xqnefk[138])[0].split()
                if len(lIIl)>=(168^170)and lIIl[(18^19)]!=_xqnefk[139]:
                    lO1l=re.search(_xqnefk[140],lIIl[(16^17)],re.I)
                    report((3719^3765)if lO1l else 0,"",_xqnefk[141]+_xqnefk[102].join(lIIl))
    except OSError:
        pass
def q_load():
    try:
        with open(QINDEX,encoding=_xqnefk[19])as Illl:
            return json.load(Illl)
    except(OSError,ValueError):
        return{}
def q_save(idx):
    with open(QINDEX,_xqnefk[142],encoding=_xqnefk[19])as Illl:
        json.dump(idx,Illl,ensure_ascii=False,indent=(33^32))
def quarantine(path):
    os.makedirs(QDIR,exist_ok=True)
    qid,idx=uuid.uuid4().hex,q_load()
    with open(path,_xqnefk[80])as Illl:
        OI1l=Illl.read()
    with open(os.path.join(QDIR,qid),_xqnefk[143])as Illl:
        Illl.write(OI1l.translate(XOR))
    idx[qid]=path
    q_save(idx)
    os.remove(path)
def q_restore(qid):
    idx=q_load()
    if os.path.exists(idx[qid]):
        raise OSError(_xqnefk[144])
    with open(os.path.join(QDIR,qid),_xqnefk[80])as Illl:
        OI1l=Illl.read().translate(XOR)
    with open(idx[qid],_xqnefk[143])as Illl:
        Illl.write(OI1l)
    q_delete(qid)
def q_delete(qid):
    idx=q_load()
    os.remove(os.path.join(QDIR,qid))
    del idx[qid]
    q_save(idx)
class App:
    def __init__(self,root):
        self.root,self.q,self.items=root,queue.Queue(),{}
        self.busy,self.cancel,self.guard=False,threading.Event(),None
        root.title(_xqnefk[145])
        root.geometry(_xqnefk[146])
        IO1l=ttk.Frame(root,padding=(32^40))
        IO1l.pack(fill=_xqnefk[147])
        for text,cmd in[(_xqnefk[148],self.pick_file),(_xqnefk[149],self.pick_dir),(_xqnefk[150],lambda:self.start(spyware_check)),(_xqnefk[151],self.cancel.set),(_xqnefk[152],self.isolate),(_xqnefk[153],self.vault)]:
            ttk.Button(IO1l,text=text,command=cmd).pack(side=_xqnefk[154],padx=(16^18))
        self.guard_var=tk.BooleanVar()
        ttk.Checkbutton(IO1l,text=_xqnefk[155],variable=self.guard_var,command=self.toggle_guard).pack(side=_xqnefk[154],padx=(44^36))
        self.tree=ttk.Treeview(root,columns=(_xqnefk[156],_xqnefk[157],_xqnefk[158],_xqnefk[159]),show=_xqnefk[160])
        for OO1l,l01l,I01l in[(_xqnefk[156],_xqnefk[161],(8053^7983)),(_xqnefk[157],_xqnefk[162],(1883^1897)),(_xqnefk[158],_xqnefk[163],(2865^2627)),(_xqnefk[159],_xqnefk[164],(6204^6552))]:
            self.tree.heading(OO1l,text=l01l)
            self.tree.column(OO1l,width=I01l)
        self.tree.tag_configure(_xqnefk[97],foreground=_xqnefk[165])
        self.tree.tag_configure(_xqnefk[98],foreground=_xqnefk[166])
        self.tree.pack(fill=_xqnefk[167],expand=True,padx=(5^13))
        self.status=ttk.Label(root,text=_xqnefk[168],padding=(700^692))
        self.status.pack(fill=_xqnefk[147])
        self.poll()
    def report(self,score,path,why):
        self.q.put((_xqnefk[169],score,path,why))
    def poll(self):
        for Il1l in range((592^664)):
            if self.q.empty():
                break
            O01l=self.q.get()
            if O01l[0]==_xqnefk[170]:
                self.status[_xqnefk[171]]=O01l[(4^5)]
                continue
            score,path,why=O01l[(6^7):]
            llOl=level(score)
            IlOl=self.tree.insert("",_xqnefk[172],values=(llOl,score,path,why),tags=(llOl,))
            self.items[IlOl]=path
        self.root.after((102^2),self.poll)
    def start(self,job):
        if self.busy:
            return messagebox.showinfo(_xqnefk[173],_xqnefk[174])
        self.busy=True
        self.cancel.clear()
        self.tree.delete(*self.tree.get_children())
        self.items.clear()
        def work():
            try:
                self.q.put((_xqnefk[170],_xqnefk[175]))
                job(self.report)
                self.q.put((_xqnefk[170],_xqnefk[176]if self.cancel.is_set()else self.summary))
            except Exception as I11l:
                self.q.put((_xqnefk[170],(_xqnefk[177]+f"{I11l}")))
            finally:
                self.busy=False
        self.summary=_xqnefk[178]
        threading.Thread(target=work,daemon=True).start()
    def scan_paths(self,paths,report):
        OlOl=IIIl=errors=lIOl=0
        for lIIl in paths:
            if self.cancel.is_set():
                break
            if os.path.abspath(lIIl)==os.path.abspath(__file__)or os.path.abspath(lIIl).startswith(QDIR+os.sep):
                continue
            try:
                score,why=scan_file(lIIl)
                OlOl+=(82^83)
                if score>=(1472^1512):
                    IIIl+=(7^6)
                    report(score,lIIl,_xqnefk[179].join(why))
            except PermissionError:
                lIOl+=(45^44)
            except Exception:
                errors+=(40^41)
            self.q.put((_xqnefk[170],(_xqnefk[180]+f"{OlOl}"+_xqnefk[108]+f"{lIIl[-90:]}")))
        self.summary=(_xqnefk[181]+f"{OlOl}"+_xqnefk[182]+f"{IIIl}"+_xqnefk[183]+f"{lIOl}"+_xqnefk[184]+f"{errors}"+_xqnefk[185])
    def pick_file(self):
        lIIl=filedialog.askopenfilename()
        if lIIl:
            lIIl=os.path.normpath(lIIl)
            self.start(lambda IIOl:self.scan_paths([lIIl],IIOl))
    def pick_dir(self):
        d=filedialog.askdirectory()
        if d:
            l1Ol=(os.path.join(IIOl,Illl)for IIOl,Il1l,OIOl in os.walk(os.path.normpath(d))for Illl in OIOl)
            self.start(lambda IIOl:self.scan_paths(l1Ol,IIOl))
    def toggle_guard(self):
        if self.guard:
            self.guard.set()
            self.guard=None
        if self.guard_var.get():
            self.guard=threading.Event()
            threading.Thread(target=self.watch,args=(self.guard,),daemon=True).start()
    def watch(self,stop):
        I1Ol=os.path.join(os.path.expanduser(_xqnefk[186]),_xqnefk[187])
        def snapshot():
            O1Ol={}
            try:
                for I11l in os.scandir(I1Ol):
                    if I11l.is_file():
                        O1Ol[I11l.path]=(I11l.stat().st_mtime,I11l.stat().st_size)
            except OSError:
                pass
            return O1Ol
        lOOl=snapshot()
        while not stop.wait((7^4)):
            IOOl=snapshot()
            for lIIl,OOOl in list(IOOl.items()):
                if lOOl.get(lIIl)!=OOOl:
                    try:
                        score,why=scan_file(lIIl)
                        self.q.put((_xqnefk[170],(_xqnefk[188]+f"{os.path.basename(lIIl)}")))
                        if score>=(591^615):
                            self.report(score,lIIl,_xqnefk[179].join(why))
                            self.root.bell()
                    except OSError:
                        del IOOl[lIIl]
            lOOl=IOOl
    def isolate(self):
        for IlOl in self.tree.selection():
            lIIl=self.items.get(IlOl)
            if lIIl and os.path.isfile(lIIl)and messagebox.askyesno(_xqnefk[189],(_xqnefk[190]+f"{lIIl}")):
                try:
                    quarantine(lIIl)
                    self.tree.delete(IlOl)
                except OSError as I11l:
                    messagebox.showerror(_xqnefk[191],str(I11l))
    def vault(self):
        l0Ol=tk.Toplevel(self.root)
        l0Ol.title(_xqnefk[153])
        I0Ol=tk.Listbox(l0Ol,width=(1970^2006))
        I0Ol.pack(fill=_xqnefk[167],expand=True,padx=(345^337),pady=(583^591))
        O0Ol=list(q_load())
        for i in O0Ol:
            I0Ol.insert(_xqnefk[172],q_load()[i])
        def act(fn):
            if I0Ol.curselection():
                i=I0Ol.curselection()[0]
                if messagebox.askyesno(_xqnefk[192],_xqnefk[193],parent=l0Ol):
                    try:
                        fn(O0Ol.pop(i))
                        I0Ol.delete(i)
                    except(OSError,KeyError)as I11l:
                        messagebox.showerror(_xqnefk[194],str(I11l),parent=l0Ol)
                        l0Ol.destroy()
        ttk.Button(l0Ol,text=_xqnefk[195],command=lambda:act(q_restore)).pack(side=_xqnefk[154],padx=(27^19),pady=(414^406))
        ttk.Button(l0Ol,text=_xqnefk[196],command=lambda:act(q_delete)).pack(side=_xqnefk[154])
if __name__==_xqnefk[197]:
    import shield
    shield.main()
