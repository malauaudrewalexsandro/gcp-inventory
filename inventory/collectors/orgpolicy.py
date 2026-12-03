"""Status organization policy efektif di tiap project (Panduan Audit Bagian 2 poin 2).

"Efektif" = setelah pewarisan dari organisasi/folder, jadi policy yang di-set di level org ikut terbaca.
"""
from .. import config, state
from ..util import err


def _evaluate(pol):
    """Tentukan apakah policy efektif menegakkan constraint. Kembalikan (enforced, daftar_detail)."""
    enforced, details = False, []
    for rule in (pol.spec.rules if pol.spec else []):
        kind = rule._pb.WhichOneof("kind")
        if kind == "enforce":                       # constraint boolean
            enforced = enforced or bool(rule.enforce)
        elif kind == "deny_all":                    # constraint list: tolak semua
            enforced = True
            details.append("deny_all")
        elif kind == "allow_all":                   # constraint list: izinkan semua (= tidak ditegakkan)
            details.append("allow_all")
        elif kind == "values":                      # constraint list: daftar nilai tertentu
            if rule.values.allowed_values:
                enforced = True
                details.append("allowed=" + ",".join(rule.values.allowed_values))
            if rule.values.denied_values:
                enforced = True
                details.append("denied=" + ",".join(rule.values.denied_values))
    return enforced, details


def check_org_policies(pid):
    """Status efektif (setelah pewarisan org/folder) tiap constraint di ORG_CONSTRAINTS."""
    rows = []
    for constraint, ctype in config.ORG_CONSTRAINTS.items():
        try:
            pol = state.ORGPOLICY.get_effective_policy(name=f"projects/{pid}/policies/{constraint}")
            enforced, details = _evaluate(pol)
            status = "ENFORCED" if enforced else "NOT_ENFORCED"
            rows.append({"project_id": pid, "constraint": constraint, "type": ctype, "status": status,
                         "detail": "; ".join(details), "flags": "" if enforced else "NOT_ENFORCED"})
        except Exception as e:
            if type(e).__name__ in ("NotFound", "InvalidArgument"):
                # constraint tidak ada / tidak berlaku di org ini -> dicatat UNAVAILABLE, bukan error
                rows.append({"project_id": pid, "constraint": constraint, "type": ctype,
                             "status": "UNAVAILABLE", "detail": type(e).__name__, "flags": ""})
            else:
                err(pid, f"orgpolicy:{constraint}", e)
    return rows
