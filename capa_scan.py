"""Quét tay bằng capa.exe của Mandiant: liệt kê những gì một file PE có thể làm."""
import json, os, subprocess
import mini_antivirus as av

DIR = os.path.join(av.BASE, "capa")
EXE = os.path.join(DIR, "capa.exe")
RULES = os.path.join(DIR, "rules")  # bộ chuẩn + luật riêng, build.yml gộp sẵn

def report(path, timeout=600):
    try:
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return ""  # capa chỉ có ích với file chạy
    except OSError as e:
        return f"capa: không đọc được file ({e})"
    if not os.path.isfile(EXE):
        return "capa: chưa có capa.exe trong thư mục capa."
    env = dict(os.environ)
    tmp = os.path.join(DIR, "tmp")  # capa tự giải nén vào TEMP: để trong Program Files cho app khỏi tự chặn
    try:
        os.makedirs(tmp, exist_ok=True)
        env["TEMP"] = env["TMP"] = tmp
    except OSError:
        pass
    try:
        rules_arg = ["-r", RULES] if os.path.isdir(RULES) else []
        done = subprocess.run([EXE, "--json", *rules_arg, path], capture_output=True, env=env, timeout=timeout,
                              creationflags=subprocess.CREATE_NO_WINDOW)
        rules = json.loads(done.stdout)["rules"]
    except subprocess.TimeoutExpired:
        return f"capa: chạy quá {timeout // 60} phút, đã dừng."
    except OSError as e:
        return f"capa: không chạy được ({e})"
    except (ValueError, KeyError):
        error = done.stderr.decode("utf-8", "replace").strip()[-600:]
        return f"capa: không phân tích được file này.\n{error}"
    lines = []
    for name, rule in rules.items():
        meta = rule["meta"]
        if not (meta.get("lib") or meta.get("is_subscope_rule") or meta.get("capa/subscope-rule")):
            lines.append(f"- {name}  [{meta.get('namespace') or '?'}]")
    if not lines:
        return "capa: không nhận ra khả năng nào (file có thể bị đóng gói)."
    return "capa cho rằng file này có thể:\n" + "\n".join(sorted(lines))
