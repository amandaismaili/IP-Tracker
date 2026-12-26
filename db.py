from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import os
from dotenv import load_dotenv

load_dotenv()
url = os.getenv("ASYNC_DATABASE_URL")
if url is None:
    raise RuntimeError("Url not found, check your .env file")

engine = create_async_engine(url)

AsyncSessionLocal = async_sessionmaker(
    engine, 
    expire_on_commit = False
)

async def get_db():
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise