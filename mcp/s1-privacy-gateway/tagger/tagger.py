"""GLiNER2-PII behind a pipe: one JSON request per line on stdin, one JSON answer per line on stdout.

Started by lib/tagger.js. It opens no port, runs offline, and reports errors
by type only, because a message could quote the text being checked.
"""
import json
import os
import sys

out = os.fdopen(os.dup(1), "w", encoding="utf-8")
os.dup2(2, 1)  # anything a library prints must not end up between the answers


def say(msg):
    out.write(json.dumps(msg, ensure_ascii=False) + "\n")
    out.flush()


LABELS = {
    "person": "PER", "first_name": "PER", "last_name": "PER", "company name": "ORG",
    "username": "ACC", "street_address": "ADDR", "phone_number": "PHONE",
    "account_id": "ID", "national_id_number": "ID",
    "password": "SECRET", "secret": "SECRET", "recovery_code": "SECRET",
}


def main():
    try:
        from gliner2 import GLiNER2
        model = GLiNER2.from_pretrained(sys.argv[1])
        model.eval()
    except Exception as e:  # noqa: BLE001
        say({"ready": False, "error": type(e).__name__})
        return
    say({"ready": True})
    for line in sys.stdin:
        req = json.loads(line)
        try:
            res = model.batch_extract_entities(
                req["texts"], list(LABELS), batch_size=8, threshold=req["threshold"], include_confidence=True)
            if len(res) != len(req["texts"]):
                raise ValueError
            found = [[{"t": LABELS[label], "v": x["text"], "p": round(float(x["confidence"]), 3)}
                      for label, xs in r["entities"].items() for x in xs] for r in res]
            say({"id": req["id"], "found": found})
        except Exception as e:  # noqa: BLE001
            say({"id": req["id"], "error": type(e).__name__})


main()
