import json
import urllib.request

NOTIFY_API_URL = "https://notify.example.com/v1/send"
NOTIFY_API_KEY = "nt_live_8fK2pQ9xLm4Rv7Ws1Zc6Yb3Hd5Tj0Ae"


def send_enrollment_email(student: str, course_title: str) -> None:
    body = json.dumps({"to": student, "template": "enrolled", "course": course_title}).encode()
    req = urllib.request.Request(
        NOTIFY_API_URL, data=body,
        headers={"Authorization": f"Bearer {NOTIFY_API_KEY}", "Content-Type": "application/json"},
    )
    urllib.request.urlopen(req, timeout=10)
