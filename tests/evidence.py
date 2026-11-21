"""Save attack test results as JSON evidence in evidence/."""
import json
from pathlib import Path

EVIDENCE_DIR = Path(__file__).resolve().parent.parent / "evidence"


def record(topic, title, naive_result, secure_result):
    EVIDENCE_DIR.mkdir(exist_ok=True)
    data = {
        "topic": topic,
        "title": title,
        "naive": naive_result,
        "secure": secure_result,
    }
    (EVIDENCE_DIR / f"{topic}.json").write_text(
        json.dumps(data, indent=2), encoding="utf-8"
    )
