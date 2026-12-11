# prepend_time.py - writes <out> = "Current date/time: <local time, UTC+03:00>" line + contents of <queryfile>.
# Own code, stdlib only. Does not modify the input query file.
import sys, datetime
q, out = sys.argv[1], sys.argv[2]
now = datetime.datetime.now().astimezone()
line = "Current date/time: %s (local time, UTC%s). Use this exact date and time in every note line you write.\n\n" % (
    now.strftime("%Y-%m-%d %H:%M"), now.strftime("%z")[:3] + ":" + now.strftime("%z")[3:])
body = open(q, encoding="utf-8-sig").read()
open(out, "w", encoding="utf-8").write(line + body)
print(line.strip())
