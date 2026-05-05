from cachetools import TTLCache
import threading

# Store up to 500 unique query results, each expires after 5 minutes
query_cache = TTLCache(maxsize=500, ttl=300)
cache_lock = threading.Lock()