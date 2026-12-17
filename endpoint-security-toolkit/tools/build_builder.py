#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
스크립트 빌더 생성기 v1.1
  - builder/builder_template.html 에 현재 스크립트(windows/, macos/)를 그대로 내장해
    오프라인 단일 파일 builder/보안점검 스크립트 빌더_v<버전>.html 을 만듭니다.
  - 점검 항목 목록과 Windows 수명주기 표는 스크립트 본체에서 직접 읽으므로
    스크립트를 고친 뒤 이 파일만 다시 실행하면 빌더가 같은 내용으로 갱신됩니다.
  - 사용법:  python3 tools/build_builder.py
"""
import base64, json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIN_PS1 = os.path.join(ROOT, "windows", "win_sec.ps1")
WIN_BAT = os.path.join(ROOT, "windows", "보안점검조치_실행.bat")
MAC_CMD = os.path.join(ROOT, "macos", "Mac_보안점검조치.command")
TEMPLATE = os.path.join(ROOT, "builder", "builder_template.html")

# 자동 조치를 지원하는 항목 (스크립트의 Fix-Allowed / fix_ok 호출과 일치해야 함 — 아래에서 검증)
def fix_ids(text, pattern):
    return sorted(set(re.findall(pattern, text)))

def b64(path):
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode("ascii")

def main():
    ps1 = open(WIN_PS1, encoding="utf-8-sig").read()
    mac = open(MAC_CMD, encoding="utf-8").read()

    version = re.search(r"\$TOOL_VERSION\s*=\s*'([^']+)'", ps1).group(1)
    build = re.search(r"\$TOOL_BUILD\s*=\s*'([^']+)'", ps1).group(1)
    mac_ver = re.search(r'TOOL_VERSION="([^"]+)"', mac).group(1)
    if mac_ver != version:
        sys.exit(f"버전 불일치: Windows {version} / macOS {mac_ver}")

    win_fix = set(fix_ids(ps1, r"Fix-Allowed '([A-Z]+-\d+)'"))
    mac_fix = set(fix_ids(mac, r"fix_ok (MAC-\d+)"))

    win_items = [{"id": i, "title": t, "fix": i in win_fix}
                 for i, t in re.findall(r'^\s*Emit "([A-Z]+-\d+)" "([^"]+)"', ps1, re.M)]
    mac_items = [{"id": i, "title": t, "fix": i in mac_fix}
                 for i, t in re.findall(r'^emit "(MAC-\d+)" "([^"]+)"', mac, re.M)]
    for name, items, fx in (("Windows", win_items, win_fix), ("macOS", mac_items, mac_fix)):
        missing = fx - {x["id"] for x in items}
        if missing:
            sys.exit(f"{name}: 자동 조치 ID {missing} 에 해당하는 점검 항목이 없음")
    order = lambda x: (x["id"].split("-")[0], int(x["id"].split("-")[1]))
    win_items.sort(key=order); mac_items.sort(key=order)

    rows = re.findall(r"@\((\d+),\s*'([^']+)',\s*'([^']+)',\s*'([^']*)',\s*'([^']*)',\s*'([^']*)',\s*'([^']*)'\)", ps1)
    win_lc = [{"build": int(b), "product": p, "version": v, "hp": hp, "ee": ee, "ltsc": lt, "iot": iot}
              for b, p, v, hp, ee, lt, iot in rows]
    srv_lc = [{"build": int(b), "product": p, "eol": d}
              for b, p, d in re.findall(r"(\d+)=@\('(Windows Server \d+)','([\d-]+)'\)", ps1)]
    if not win_lc or not srv_lc:
        sys.exit("수명주기 표를 스크립트에서 읽지 못함")

    payload = {
        "version": version,
        "items": {"windows": win_items, "macos": mac_items},
        "winLifecycle": win_lc,
        "srvLifecycle": sorted(srv_lc, key=lambda r: r["build"]),
        "files": {
            "windows": [{"name": "win_sec.ps1", "b64": b64(WIN_PS1)},
                        {"name": "보안점검조치_실행.bat", "b64": b64(WIN_BAT)}],
            "macos": [{"name": "Mac_보안점검조치.command", "b64": b64(MAC_CMD), "exec": True}],
        },
    }
    tpl = open(TEMPLATE, encoding="utf-8").read()
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    html = (tpl.replace("/*__PAYLOAD__*/null", data)
               .replace("__VERSION__", version).replace("__BUILD__", build))
    out = os.path.join(ROOT, "builder", f"보안점검 스크립트 빌더_v{version}.html")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(html)
    print(f"완료: {out}")
    # GitHub Pages 배포본 (저장소 루트 docs/index.html, Pages 소스: /docs)
    pages_dir = os.path.join(os.path.dirname(ROOT), "docs")
    os.makedirs(pages_dir, exist_ok=True)
    with open(os.path.join(pages_dir, "index.html"), "w", encoding="utf-8", newline="\n") as f:
        f.write(html)
    open(os.path.join(pages_dir, ".nojekyll"), "w").close()
    print(f"완료: {os.path.join(pages_dir, 'index.html')}")
    print(f"  Windows 항목 {len(win_items)}개(자동 조치 {len(win_fix)}) / macOS 항목 {len(mac_items)}개(자동 조치 {len(mac_fix)})")
    print(f"  수명주기 행: 클라이언트 {len(win_lc)} / 서버 {len(srv_lc)}")

if __name__ == "__main__":
    main()
