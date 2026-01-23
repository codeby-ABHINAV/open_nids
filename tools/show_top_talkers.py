# tools/show_top_talkers.py
from analysis.top_talkers import (
    get_top_source_talkers,
    get_top_destination_talkers
)

print("\n🔥 Top Source Talkers")
for ip, count in get_top_source_talkers():
    print(f"{ip:20} {count}")

print("\n🎯 Top Destination Talkers")
for ip, count in get_top_destination_talkers():
    print(f"{ip:20} {count}")
