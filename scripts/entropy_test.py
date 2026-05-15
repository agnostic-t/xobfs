import sys
import collections
import math

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = collections.Counter(data)
    length = len(data)
    return -sum((count/length) * math.log2(count/length) for count in freq.values())

with open("./logs.txt") as f:
    hex_lines = [line.strip() for line in f if line.strip()]

try:
    outputs = [bytes.fromhex(line) for line in hex_lines]
except ValueError as e:
    print(f"[!] failed to parse hex values: {e}")
    sys.exit(1)

first_patterns = {outputs[0][i:i+4] for i in range(len(outputs[0]) - 3)}
common_patterns = first_patterns.copy()

for pkt in outputs[1:]:
    pkt_patterns = {pkt[i:i+4] for i in range(len(pkt) - 3)}
    common_patterns &= pkt_patterns

print(f"Common 4-bytes words between all packets: {len(common_patterns)}")
if common_patterns:
    print(f"- exmaple: {[p.hex() for p in list(common_patterns)[:5]]}")

print("\nEntropy check:")
low_entropy_found = False
for i, pkt in enumerate(outputs):
    e = shannon_entropy(pkt)
    if e < 7.4:
        print(f"[!] Packet #{i}: entropy = {e:.4f} (bellow 7.4)")
        low_entropy_found = True

if not low_entropy_found:
    print(f"✓ All {len(outputs)} packets have entropy >= 7.4 bit/byte")
