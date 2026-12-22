import json
import sys
from pathlib import Path

ROOT = Path("reports/container")

def load(name):
    p = ROOT / name
    if not p.exists():
        print(f"NOT_COMPLETED: {name} missing")
        sys.exit(2)
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"NOT_COMPLETED: cannot parse {name}: {e}")
        sys.exit(2)

def main():
    # 1. Trivy config (Dockerfile)
    cfg = load("trivy-config.json")
    cfg_failures = 0
    for r in cfg.get("Results", []):
        s = r.get("MisconfSummary") or {}
        cfg_failures += int(s.get("Failures", 0))
    if cfg_failures > 0:
        print(f"BLOCKED: trivy config failures={cfg_failures}")
        sys.exit(1)
    print("trivy config: OK (failures=0)")

    # 2. Trivy image (vulnerabilities)
    img = load("trivy-image.json")
    high_crit = 0
    for r in img.get("Results", []):
        for v in (r.get("Vulnerabilities") or []):
            if v.get("Severity") in ("HIGH", "CRITICAL"):
                high_crit += 1
    if high_crit > 0:
        print(f"BLOCKED: trivy image HIGH/CRITICAL={high_crit}")
        sys.exit(1)
    print("trivy image: OK (HIGH/CRITICAL=0)")

    print("GATES: CLEAN — publish allowed")
    sys.exit(0)

if __name__ == "__main__":
    main()
