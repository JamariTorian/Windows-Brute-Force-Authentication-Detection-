import json
import sys
from pathlib import Path

def detect(e):
    kind = e.get("kind")
    if kind == "powershell" and e.get("event_id") == 4104:
        script = e.get("script", "").lower()
        if any(x in script for x in ("frombase64string", "invoke-expression", "downloadstring")):
            return "T1059.001"
    if kind == "process_access" and e.get("event_id") == 10:
        target = e.get("target", "").replace("\\", "/").lower().split("/")[-1]
        if target == "lsass.exe" and int(e.get("access", "0"), 16) & 0x10:
            return "T1003.001"
    if kind == "email":
        sender = e.get("sender_domain", "").lower()
        reply = e.get("reply_domain", "").lower()
        if (sender and reply and sender != reply) or e.get("attachment", "").lower().endswith((".exe", ".js", ".iso")):
            return "T1566"
    if kind == "account" and e.get("event_id") == 4720 and e.get("local") is True and not e.get("approved", False):
        return "T1136.001"
    return None

if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).with_name("events.json")
    for event in json.loads(path.read_text()):
        technique = detect(event)
        if technique:
            print(json.dumps({"id":event["id"],"technique":technique,"status":"investigate"}))
