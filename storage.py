from sqlalchemy.dialects.postgresql import insert
from sqlalchemy import func

#from filtering import data, find_attackers
import models


async def save_alerts(session, alerts):
    if not alerts:
        return 


    rows = [
        {
            "ip": a.ip,
            "username": a.username,
            "failure_count": a.failure_count,
            "first_seen": a.first_seen
        }

        for a in alerts
    ]

    stmt = insert(models.AlertRecords).values(rows)
    stmt = stmt.on_conflict_do_update(
        index_elements= ["ip", "username"],
        set_ = {
            "failure_count": func.greatest(models.AlertRecords.failure_count, stmt.excluded.failure_count),
            "first_seen": func.least(models.AlertRecords.first_seen, stmt.excluded.first_seen)
        }
    )

    await session.execute(stmt)
    await session.commit()