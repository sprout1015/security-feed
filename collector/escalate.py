"""나눠 쓰기(C 규칙): 오늘 판단을 Opus에 맡길지 정한다.

평소에는 가벼운 모델(Sonnet)이 보고서를 쓰고, 실제 영향 가능성이 있는 새 항목이 있는 날만 Opus가 쓴다.
규칙은 config/escalation.json. 애매하면 항상 Opus(escalate=true)로 보낸다.
"""
from __future__ import annotations

import re
from pathlib import Path

from common import CONFIG, extract_ids, load_json


def _added_lines(root: Path, s: dict) -> list[str]:
    p = s.get("diff_path")
    if not p or not (root / p).exists():
        return []
    return [ln[1:] for ln in (root / p).read_text(encoding="utf-8", errors="ignore").splitlines()
            if ln.startswith("+") and not ln.startswith("+++")]


def _artifacts(dep: dict) -> set[str]:
    """모든 서비스의 패키지 이름. Maven은 group:artifact 중 artifact만, npm/PyPI는 이름 그대로."""
    names = set()
    for pkgs in dep.values():
        for k in pkgs:
            names.add(k.split(":")[-1].lower())
    return names


def _module_used(prefixes: list[str], arts: set[str]) -> list[str]:
    hit = []
    for p in prefixes:
        p = p.lower()
        exact_or_prefix = [a for a in arts if a == p or (p.endswith("-") and a.startswith(p)) or a.startswith(p + "-")]
        hit += exact_or_prefix
    return sorted(set(hit))


def decide(out: Path, src: dict, kev: dict, cve: dict, lib_new: int, new_kev: list[str], step_errors: dict) -> dict:
    cfg = load_json(CONFIG / "escalation.json", {}) or {}
    root = out.parent.parent
    inv_sources = set((cfg.get("inventory_sources") or {}).get("ids", []))
    mod_cfg = cfg.get("module_sources") or {}
    dep = (load_json(out / "dependency_index.json", {}) or {}).get("services", {})
    arts = _artifacts(dep)

    reasons: list[str] = []
    skipped: list[str] = []  # Opus로 보내지 않은 근거(보고서에 그대로 옮겨 쓸 수 있게)

    if step_errors:
        reasons.append("수집 단계 오류: " + ", ".join(step_errors))
    if lib_new:
        reasons.append(f"라이브러리 새 항목·새 권고 {lib_new}건")
    hits = cve.get("hits") or []
    if hits:
        reasons.append("레이더 기준 통과 CVE: " + ", ".join(h["cve"] for h in hits[:5]))

    # 감시 목록 inventory 제품에 해당하는 새 KEV
    wl = load_json(CONFIG / "watchlist.json", {}) or {}
    inv_labels = {p["label"] for p in wl.get("products", []) if p.get("group") == "inventory"}
    for v in kev.get("recent", []) or []:
        if v["cve"] in new_kev and inv_labels.intersection(v.get("watch") or []):
            reasons.append(f"인벤토리 제품 새 KEV: {v['cve']} ({v['vendor']} {v['product']})")

    for s in src.get("sources", []) or []:
        sid = s["id"]
        if sid not in inv_sources:
            continue
        if s.get("status") == "error":
            reasons.append(f"인벤토리 소스 수집 실패: {sid}")
            continue
        if s.get("status") != "changed":
            continue
        new_ids = s.get("new_ids") or []
        added = _added_lines(root, s)
        if not new_ids:
            if added and all(not extract_ids(ln) for ln in added if ln.strip()):
                reasons.append(f"{sid}: 식별자 없는 새 줄 {len(added)}개(새 공지인지 판단 필요)")
            else:
                skipped.append(f"{sid}: 새 식별자 없음(순서·재등장만)")
            continue
        mc = mod_cfg.get(sid)
        if not mc:
            reasons.append(f"{sid}: 새 식별자 {', '.join(new_ids[:5])}")
            continue
        pat = re.compile(mc["line_pattern"])
        text_path = root / s["text_path"] if s.get("text_path") else None
        pool = added + (text_path.read_text(encoding="utf-8", errors="ignore").splitlines() if text_path and text_path.exists() else [])
        for i in new_ids:
            proj = None
            for ln in pool:
                m = pat.search(ln)
                if m and m.group(mc["id_group"]) == i:
                    proj = m.group(mc["project_group"]).strip()
                    break
            if proj is None:
                reasons.append(f"{sid}: {i} 공지 줄을 찾지 못함")
                continue
            prefixes = (mc.get("projects") or {}).get(proj)
            if not arts:
                reasons.append(f"{sid}: {i} ({proj}) — dependency_index 없음, 사용 여부 확인 불가")
                continue
            if prefixes is None:
                reasons.append(f"{sid}: {i} ({proj}) — 패키지 대응 규칙 없음")
                continue
            used = _module_used(prefixes, arts)
            if used:
                reasons.append(f"{sid}: {i} ({proj}) — 사용 중: {', '.join(used[:3])}")
            else:
                skipped.append(f"{sid}: {i} ({proj}) — 의존성 목록에 없음")

    return {"escalate": bool(reasons), "model": "opus" if reasons else "sonnet",
            "reasons": reasons, "not_escalated": skipped}
