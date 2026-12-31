"""IOC của LOKI (bộ signature-base, giấy phép DRL 1.1), đặt trong thư mục iocs cạnh app.
Chỉ đọc 3 file chính: thư mục gốc còn có file hash "báo nhầm", nạp lẫn vào là chặn nhầm."""
import functools, os, re

def rows(base, name):
    try:
        with open(os.path.join(base, "iocs", name), encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    yield [part.strip() for part in line.split(";")]
    except OSError:
        return

def hashes(base):
    """(hash, mô tả) cho MD5/SHA1/SHA256. Dòng 3 cột có điểm, dưới 70 thì không đủ để chặn."""
    for cols in rows(base, "hash-iocs.txt"):
        key = cols[0].lower()
        if not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", key):
            continue
        if len(cols) > 2 and cols[1].isdigit() and int(cols[1]) < 70:
            continue
        yield key, "LOKI: " + (cols[-1] if len(cols) > 1 else "hash độc hại")

def c2(base):
    return [cols[0].lower() for cols in rows(base, "c2-iocs.txt")]

@functools.lru_cache(maxsize=None)
def filename_rules(base):
    rules = []
    for cols in rows(base, "filename-iocs.txt"):
        try:
            score = int(cols[1])
            if score > 0:
                unless = re.compile(cols[2]) if len(cols) > 2 and cols[2] else None
                rules.append((re.compile(cols[0]), score, unless))
        except (IndexError, ValueError, re.error):
            continue
    return rules

def filename_score(base, path):
    return max((score for pattern, score, unless in filename_rules(base)
                if pattern.search(path) and not (unless and unless.search(path))), default=0)
