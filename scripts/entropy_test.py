with open("./logs.txt") as f:
    substrings = f.read().splitlines()
# substrings = ["049dcdb2ffce669f87dd1870f3901ce8572c75b84ab64f3f1d8542c54b669aca2b1e8982727e784360f9da76372d380251af7e312f3e78379a4feb175c671a35de760b3f3737de7337dec4de7676370b35f51e0b3f9924bb54fd7692371ec43535732418993f0b733fb8e4e4990b3124b8bb767373fd92e4353f3f0bf53173cfbb7699187376bb54c499993f54370bf576cf76b83c54993c7618313f1e1e1e31cfb854de1efd1ecf18cfc499243f3cde9224fd37357654243fc4dee435311876fdb83737bb92732454cf0b1e543f0b355499762437b8543f353cbb3cfdbbfdcf350bdefd927654353176e43f7624c4c43f762476cf927618cfe43f37b8b835f5761ede31f537e4249918182473763cbb7637decf1ecfc4b892cf76c43f73e4de739976de730bf5f51efdbb1ee499733f7618c4761e7399763554c47637f5c41e7635370b3737bbe435cf76763135e4370b1818fd54313ffde454351e3ccf99f5bb18373c99cf353f760b3718b8f531373fb873bb3754e4f5e4c4de3f0bf592f5f5241eb876bb35f50b357618b8bb763fbb3124b831bbe476cfdefdcf54f51ee43fb8543c92767392e43fcf92deb8bbf592243fdede9992311835cfbb3f731e1e763554549276357676767676cf769999cfdecf1e7637353f0b762473de1e92de0b7631c4c4fdcff518fde473243f3c76763773cf3f7335fdfdb8cf3f7631f59231350b1835769231c418f576b876b8cf3c0b0bcff5c476e4761824e492de1e3524"]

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

print("[process can take a while, please wait]")
found = find_repeating_substrings(substrings, min_length=7, min_occurrences=2)

print(f"{len(found)} substrings were found\n")
for sub, info in list(found.items())[:30]:
    print(f"'{sub}' occurences: {info['count']}, strings: {sorted(info['in_strings'])}")
