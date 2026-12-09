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


def _ver(v: str):
    parts = re.findall(r"\d+", v)
    return tuple(int(x) for x in parts[:4]) if parts else None


def _in_range(installed: str, rng: str):
    """'4.0.0 ~ <4.0.10' 또는 '<2.4.7' 한 구간. 판단 못 하면 None."""
    iv = _ver(installed)
    m = re.fullmatch(r"\s*(?:([\w.\-]+)\s*~\s*)?<\s*([\w.\-]+)\s*", rng)
    if not iv or not m:
        return None
    lo, hi = (_ver(m.group(1)) if m.group(1) else (0,)), _ver(m.group(2))
    if hi is None or lo is None:
        return None
    return lo <= iv < hi


def _dep_versions(dep: dict, prefixes: list[str]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for pkgs in dep.values():
        for k, vs in pkgs.items():
            a = k.split(":")[-1].lower()
            for p in prefixes:
                p = p.lower()
                if a == p or (p.endswith("-") and a.startswith(p)) or a.startswith(p + "-"):
                    out.setdefault(a, set()).update(vs if isinstance(vs, list) else [vs])
    return out


def _radar_hit_needs_opus(h: dict, projects: dict, dep: dict):
    """(필요 여부, 근거). 하위 모듈 대응 표가 있는 제품만 걸러낸다. 모르면 True."""
    aff = h.get("affected") or []
    ranges = h.get("affected_versions") or []
    if not aff or not dep:
        return True, "영향 제품·의존성 정보 없음"
    for a in aff:
        proj = a.split("/", 1)[-1].strip()
        pre = projects.get(proj)
        if pre is None:
            return True, f"{proj} 대응 규칙 없음"
        used = _dep_versions(dep, pre)
        if not used:
            continue  # 이 모듈은 쓰지 않음
        # 쓰는 모듈이면 설치 버전이 영향 범위에 드는지
        rs = []
        for r in ranges:
            if r.split(":", 1)[0].strip().endswith(proj):
                rs += [x for x in r.split(":", 1)[1].split(",")]
        if not rs:
            return True, f"{proj} 사용 중, 영향 범위 미기재"
        main = sorted(used)[0] if proj != "Spring Framework" else ("spring-core" if "spring-core" in used else sorted(used)[0])
        for v in used[main]:
            res = [_in_range(v, r) for r in rs]
            if any(x is None for x in res):
                return True, f"{proj} 버전 범위 해석 실패"
            if any(res):
                return True, f"{proj} {main} {v} 영향 범위 안"
    return False, "미사용 모듈이거나 설치 버전이 영향 범위 밖"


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
    radar_projects = ((mod_cfg.get("spring-security") or {}).get("projects") or {})
    need, quiet_hits = [], []
    for h in hits:
        groups = h.get("watch_group") or []
        if "inventory" in groups and "Spring" in (h.get("watch") or []):
            ok, why = _radar_hit_needs_opus(h, radar_projects, dep)
        elif groups and "inventory" not in groups:
            # 기반 구성요소(baseline): 지시문 규칙상 L4 참고이고, KEV 등재나 EPSS 0.5 이상일 때만 사람 확인 대상
            e = (h.get("epss") or {}).get("epss") if isinstance(h.get("epss"), dict) else None
            if h.get("kev"):
                ok, why = True, "기반 구성요소 KEV 등재"
            elif e is None:
                ok, why = True, "기반 구성요소 EPSS 미확인"
            elif e >= 0.5:
                ok, why = True, f"기반 구성요소 EPSS {e:.2f}"
            else:
                ok, why = False, f"기반 구성요소, KEV 아님·EPSS {e:.3f}"
        else:
            ok, why = True, ""
        (need if ok else quiet_hits).append(f"{h['cve']}{(' (' + why + ')') if why else ''}")
    if need:
        reasons.append("레이더 기준 통과 CVE: " + ", ".join(need[:5]) + (f" 외 {len(need) - 5}" if len(need) > 5 else ""))
    if quiet_hits:
        skipped.append(f"레이더 {len(quiet_hits)}건은 L4 수준(미사용 모듈·설치 버전 영향 범위 밖·기반 구성요소 KEV 아님·EPSS 0.5 미만): " + ", ".join(quiet_hits[:5]))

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
