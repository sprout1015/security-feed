"""수집기 담당 모델 규칙(collector/escalate.py)을 지난 수집 자료에 다시 적용해 본다.

runs/<날짜>/ 의 저장된 자료만 읽고 아무것도 쓰지 않는다. 지금 규칙으로 각 날짜가 Opus 담당이었을지를 출력한다.
사용: python scripts/backtest_escalate.py 2026-11-25 2026-12-09   (시작일 종료일, 생략하면 runs/ 전체)
"""
from __future__ import annotations

import sys
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "collector"))
from common import load_json  # noqa: E402
from escalate import decide  # noqa: E402


def days(a: str, b: str):
    d, end = date.fromisoformat(a), date.fromisoformat(b)
    while d <= end:
        yield d.isoformat()
        d += timedelta(days=1)


def main() -> None:
    if len(sys.argv) == 3:
        targets = list(days(sys.argv[1], sys.argv[2]))
    else:
        targets = sorted(p.name for p in (ROOT / "runs").iterdir() if p.is_dir())
    opus = 0
    for d in targets:
        out = ROOT / "runs" / d
        st = load_json(out / "status.json", None)
        if not st:
            print(f"{d}\t자료 없음")
            continue
        t = st.get("today") or {}
        r = decide(out, load_json(out / "sources.json", {}), load_json(out / "kev_recent.json", {}),
                   load_json(out / "cve_radar.json", {}), t.get("library_new", 0), t.get("new_kev", []),
                   st.get("step_errors") or {})
        recorded = t.get("model", "-")
        opus += r["escalate"]
        print(f"{d}\t지금 규칙: {r['model']}\t당일 기록: {recorded}\t근거: {'; '.join(r['reasons']) or '-'}")
    print(f"합계: {len(targets)}일 중 지금 규칙으로 Opus {opus}일")


if __name__ == "__main__":
    main()
