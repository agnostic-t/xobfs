from typing import List, Dict, Set, Any

def find_repeating_substrings(
    strings: List[str],
    min_length: int = 2,
    min_occurrences: int = 2
) -> Dict[str, Dict[str, Any]]:
    substring_counts: Dict[str, int] = {}
    substring_locations: Dict[str, Set[int]] = {}

    for idx, s in enumerate(strings):
        n = len(s)
        if n < min_length:
            continue
        for i in range(n - min_length + 1):
            for j in range(i + min_length, n + 1):
                sub = s[i:j]
                substring_counts[sub] = substring_counts.get(sub, 0) + 1
                if sub not in substring_locations:
                    substring_locations[sub] = set()
                substring_locations[sub].add(idx)

    result = {
        sub: {
            'count': substring_counts[sub],
            'in_strings': substring_locations[sub]
        }
        for sub in substring_counts
        if substring_counts[sub] >= min_occurrences
    }

    return dict(sorted(result.items(), key=lambda x: (-x[1]['count'], -len(x[0]))))

with open("./logs.txt") as f:
    substrings = f.read().splitlines()

print("[process can take a while, please wait]")
found = find_repeating_substrings(substrings, min_length=7, min_occurrences=2)

print(f"{len(found)} substrings were found\n")
for sub, info in list(found.items())[:30]:
    print(f"'{sub}' occurences: {info['count']}, strings: {sorted(info['in_strings'])}")
