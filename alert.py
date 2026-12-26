from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen = True)
class Alert:
    ip: str
    username: str
    failure_count: int
    first_seen: datetime