import hashlib
import json


def normalize_filters(filters: dict) -> str:
    normalized = {}

    for key, value in filters.items():
        if value is None:
            continue  # drop empty filters
        if isinstance(value, str):
            normalized[key] = value.lower().strip()
        else:
            normalized[key] = value

    # Sort keys so {country_id, gender} == {gender, country_id}
    serialized = json.dumps(normalized, sort_keys=True)

    # Hash into a fixed-length cache key
    return hashlib.md5(serialized.encode()).hexdigest()