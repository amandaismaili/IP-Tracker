import asyncio

from db import AsyncSessionLocal
from filtering import find_attackers

from parsing import parsed_data
from storage import save_alerts



async def main():
    alerts = find_attackers(parsed_data)

    async with AsyncSessionLocal() as session:
        await save_alerts(session, alerts)

    print(f"Saved {len(alerts)} alert(s)")


if __name__ == "__main__":
    asyncio.run(main())