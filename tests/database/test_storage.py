import datetime 

from sqlalchemy import select

from alert import Alert
from models import AlertRecords
from storage import save_alerts


async def get_rows(session):
    result = await session.execute(select(AlertRecords))
    return result.scalars().all()


async def get_row(session, ip, username):
    result = await session.execute(
        select(AlertRecords).where(AlertRecords.ip == ip, AlertRecords.username == username) 
    )

    return result.scalar_one()


async def test_table_starts_empty(session):
    assert await get_rows(session) == []


async def test_saving_one_alert_stores_all_fields(session):
    alert = Alert("234.51.511.33", "mariaslz", 5, datetime.datetime(2026, 12, 19, 3, 55, 30))

    await save_alerts(session, [alert])

    row = await get_row(session, "234.51.511.33", "mariaslz")
    assert row.failure_count == 5
    assert row.first_seen == datetime.datetime(2026, 12, 19, 3, 55, 30)


async def test_saving_same_pair_twice_gives_one_row(session):
    alert = Alert("234.51.511.33", "mariaslz", 5, datetime.datetime(2026, 12, 19, 3, 55, 30))

    await save_alerts(session, [alert])
    await save_alerts(session, [alert])

    assert len(await get_rows(session)) == 1


async def test_smaller_count_does_not_lower_stored_count(session):
    big = Alert("234.51.511.33", "mariaslz", 8, datetime.datetime(2026, 12, 19, 3, 55, 30))
    small = Alert("234.51.511.33", "mariaslz", 5, datetime.datetime(2026, 12, 19, 3, 55, 30))

    await save_alerts(session, [big])
    await save_alerts(session, [small])

    assert (await get_row(session, "234.51.511.33", "mariaslz")).failure_count == 8


async def test_larger_count_raises_stored_count(session):
    small = Alert("234.51.511.33", "mariaslz", 5, datetime.datetime(2026, 12, 19, 3, 55, 30))
    big = Alert("234.51.511.33", "mariaslz", 8, datetime.datetime(2026, 12, 19, 3, 55, 30))

    await save_alerts(session, [small])
    await save_alerts(session, [big])

    assert (await get_row(session, "234.51.511.33", "mariaslz")).failure_count == 8


async def test_later_first_seen_does_not_replace_earlier_one(session):
    first = Alert("234.51.511.33", "mariaslz", 5, datetime.datetime(2026, 12, 19, 3, 55, 30))
    later = Alert("234.51.511.33", "mariaslz", 8, datetime.datetime(2026, 12, 19, 4, 30, 0))

    await save_alerts(session, [first])
    await save_alerts(session, [later])

    row = await get_row(session, "234.51.511.33", "mariaslz")
    assert row.first_seen == datetime.datetime(2026, 12, 19, 3, 55, 30)



async def test_earlier_first_seen_arriving_second_wins(session):
    later = Alert("234.51.511.33", "mariaslz", 5, datetime.datetime(2026, 12, 19, 4, 30, 0))
    earlier = Alert("234.51.511.33", "mariaslz", 5, datetime.datetime(2026, 12, 19, 3, 55, 30))

    await save_alerts(session, [later])
    await save_alerts(session, [earlier])

    row = await get_row(session, "234.51.511.33", "mariaslz")
    assert row.first_seen == datetime.datetime(2026, 12, 19, 3, 55, 30)


async def test_same_ip_different_usernames_are_separate_rows(session):
    amy = Alert("234.51.511.33", "amy", 5, datetime.datetime(2026, 12, 19, 3, 55, 30))
    bob = Alert("234.51.511.33", "bob", 5, datetime.datetime(2026, 12, 19, 3, 55, 31))

    await save_alerts(session, [amy, bob])

    assert len(await get_rows(session)) == 2


async def test_empty_list_saves_nothing(session):
    await save_alerts(session, [])

    assert await get_rows(session) == []