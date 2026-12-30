"""Bộ khớp Sigma tối giản cho luật process_creation trên Windows.
Bỏ file .yml vào thư mục sigma cạnh app. Luật dùng cú pháp chưa hỗ trợ sẽ bị bỏ qua."""
import base64, collections, fnmatch, functools, os, re
from xml.etree import ElementTree
import yaml
import mini_antivirus as av

DIR = os.path.join(av.BASE, "sigma")
SCORES = {"critical": 65, "high": 65, "medium": 35}  # 65: đóng băng rồi hỏi; 35: chỉ ghi log
VERSION = {"OriginalFileName": "OriginalFilename", "Description": "FileDescription",
           "Product": "ProductName", "Company": "CompanyName"}
FIELDS = {"Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "CurrentDirectory", *VERSION}
MODS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "windash", "base64offset", "cased"}

def patterns(value, mods):
    if "base64offset" in mods:
        raw = value.encode()
        return [re.escape(base64.b64encode(b" " * i + raw)[(0, 2, 3)[i]:(None, -3, -2)[(len(raw) + i) % 3]].decode())
                for i in range(3)]
    if "re" not in mods:
        parts = []
        for esc, star, mark, char in re.findall(r"\\([*?\\])|(\*)|(\?)|(.)", value, re.S):
            parts.append(re.escape(esc) if esc else ".*" if star else "." if mark else
                         "[-/–—―]" if char == "-" and "windash" in mods else re.escape(char))
        head = "" if mods & {"contains", "endswith"} else r"\A"
        tail = "" if mods & {"contains", "startswith"} else r"\Z"
        return [head + "".join(parts) + tail]
    return [value]

def field(key, value):
    name, *mods = key.split("|")
    mods = set(mods)
    if name not in FIELDS or mods - MODS:
        raise ValueError(key)
    flags = re.S | (0 if mods & {"cased", "re", "base64offset"} else re.I)
    flags |= (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0)

    def one(v):
        if v is None:
            return lambda e: not e[name]
        found = [re.compile(x, flags) for x in patterns(str(v), mods)]
        return lambda e: any(x.search(e[name]) for x in found)

    tests = [one(v) for v in (value if isinstance(value, list) else [value])]
    join = all if "all" in mods else any
    return lambda e: join(t(e) for t in tests)

def block(spec):
    if isinstance(spec, dict):
        tests = [field(k, v) for k, v in spec.items()]
        return lambda e: all(t(e) for t in tests)
    if isinstance(spec, list) and all(isinstance(x, dict) for x in spec):
        options = [block(x) for x in spec]
        return lambda e: any(t(e) for t in options)
    raise ValueError("tìm từ khóa tự do chưa hỗ trợ")

def condition(text, ids):
    tokens = re.findall(r"\(|\)|\||[^\s()|]+", text)
    if "|" in tokens:
        raise ValueError(text)

    def peek():
        return tokens[0].lower() if tokens else ""

    def chain(word, sub, join):
        parts = [sub()]
        while peek() == word:
            tokens.pop(0)
            parts.append(sub())
        return parts[0] if len(parts) == 1 else lambda e: join(f(e) for f in parts)

    def either():
        return chain("or", both, any)

    def both():
        return chain("and", factor, all)

    def factor():
        token = tokens.pop(0)
        if token == "(":
            f = either()
            tokens.pop(0)
            return f
        if token.lower() == "not":
            g = factor()
            return lambda e: not g(e)
        if peek() == "of":
            tokens.pop(0)
            pattern = tokens.pop(0)
            names = [n for n in ids if (pattern == "them" and not n.startswith("_")) or fnmatch.fnmatchcase(n, pattern)]
            if not names or token.lower() not in ("1", "all"):
                raise ValueError(text)
            join = all if token.lower() == "all" else any
            return lambda e: join(ids[n](e) for n in names)
        return ids[token]

    result = either()
    if tokens:
        raise ValueError(text)
    return result

@functools.lru_cache(maxsize=None)
def rules():  # chỉ nạp khi cần, app giao diện đang giao cho service thì khỏi tốn RAM
    loaded, skipped = [], 0
    for root, _, files in os.walk(DIR):
        for name in files:
            if not name.endswith((".yml", ".yaml")):
                continue
            try:
                with open(os.path.join(root, name), encoding="utf-8") as f:
                    docs = list(yaml.safe_load_all(f))
            except (OSError, UnicodeDecodeError, yaml.YAMLError):
                skipped += 1
                continue
            for doc in docs:
                try:
                    points = SCORES.get(doc.get("level"))
                    source = doc.get("logsource", {})
                    if (not points or source.get("category") != "process_creation"
                            or source.get("product", "windows") != "windows"):
                        continue
                    found = dict(doc["detection"])
                    cond = found.pop("condition")
                    found.pop("timeframe", None)
                    ids = {k: block(v) for k, v in found.items()}
                    tests = [condition(c, ids) for c in (cond if isinstance(cond, list) else [cond])]
                    loaded.append((doc.get("title", name), points, tests))
                except (ValueError, KeyError, IndexError, TypeError, AttributeError, re.error):
                    skipped += 1
    return loaded, skipped

@functools.lru_cache(maxsize=256)
def version_info(path):
    try:
        import pefile
        pe = pefile.PE(path, fast_load=True)
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
            return {k.decode(): v.decode(errors="replace") for group in getattr(pe, "FileInfo", [])
                    for info in group for table in getattr(info, "StringTable", [])
                    for k, v in table.entries.items()}
        finally:
            pe.close()
    except Exception:
        return {}

def joined(args):
    return " ".join(f'"{a}"' if " " in a else a for a in args)

class Event(dict):
    """Các trường của một tiến trình, chỉ đọc khi có luật hỏi tới."""
    def __init__(self, p):
        super().__init__()
        self.p = p

    def __missing__(self, name):
        try:
            value = self.read(name)
        except Exception:  # tiến trình đã thoát hoặc không đủ quyền
            value = ""
        self[name] = value or ""
        return self[name]

    def read(self, name):
        p = self.p
        if name == "Image":
            return p.exe()
        if name == "CommandLine":
            return joined(p.cmdline())
        if name == "ParentImage":
            return p.parent().exe()
        if name == "ParentCommandLine":
            return joined(p.parent().cmdline())
        if name == "User":
            return p.username()
        if name == "CurrentDirectory":
            return p.cwd()
        return version_info(self["Image"]).get(VERSION[name], "")

def check(p):
    return match(Event(p))

def sysmon_event(xml):
    """XML của Sysmon Event ID 1; tên trường trùng tên trường Sigma."""
    data = ElementTree.fromstring(xml).iter("{http://schemas.microsoft.com/win/2004/08/events/event}Data")
    return collections.defaultdict(str, {d.get("Name"): d.text or "" for d in data})

def match(event):
    score, why = 0, []
    for title, points, tests in rules()[0]:
        if any(t(event) for t in tests):
            score, why = max(score, points), why + [f"Sigma: {title}"]
    return score, why
