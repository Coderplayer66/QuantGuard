from datetime import datetime
from zoneinfo import ZoneInfo
ET = ZoneInfo("America/New_York")
def is_regular_session(_dt: datetime | None = None) -> bool:
    return True
