#!/usr/bin/env python3
"""tests/decode_mail.py FILE: print a mail captured by the stub mailer as JSON (headers, and per MIME part: type, file name,
sha256 of the decoded bytes and, for text parts, the text), so run_tests.sh can check it with jq."""
import email, hashlib, json, sys
from email import policy

m = email.message_from_binary_file(open(sys.argv[1], "rb"), policy=policy.default)
parts = []
for p in m.walk():
    if p.is_multipart():
        parts.append({"type": p.get_content_type(), "multipart": True})
        continue
    data = p.get_payload(decode=True) or b""
    item = {"type": p.get_content_type(), "filename": p.get_filename(), "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "disposition": p.get_content_disposition()}
    if p.get_content_maintype() == "text":
        item["text"] = data.decode("utf-8", "replace")
    parts.append(item)
print(json.dumps({"from": m["From"], "to": m["To"], "subject": m["Subject"], "type": m.get_content_type(),
                  "headers": [k for k in m.keys()], "parts": parts}))
