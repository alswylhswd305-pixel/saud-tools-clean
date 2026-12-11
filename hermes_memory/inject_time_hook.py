# Hermes pre_llm_call shell hook (proposed): prints JSON {"context": ...} with local date/time (UTC+03:00).
import sys, json, datetime
sys.stdin.read()
n = datetime.datetime.now().astimezone()
print(json.dumps({"context": "Current date/time: %s (local time, UTC+03:00). Use this exact date and time in every note line you write." % n.strftime("%Y-%m-%d %H:%M")}))
