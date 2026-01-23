# tools/show_timeline.py

from web.models import get_recent_events

print("\n=== SECURITY EVENT TIMELINE ===\n")

events = get_recent_events(20)

for e in events:
    print(f"[{e['timestamp']}] {e['severity']} | {e['alert_type']} | {e['src_ip']}")
