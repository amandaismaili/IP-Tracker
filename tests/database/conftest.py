import os

import pytest_asyncio
from dotenv import load_dotenv
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from models import Base

load_dotenv()

@pytest_asyncio.fixture
async def session():
    url = os.getenv("TEST_ASYNC_DATABASE_URL")

    if url is None:
        raise RuntimeError("TEST_ASYNC_DATABASE_URL is not set, check your .env file")

    engine = create_async_engine(url)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        yield session

    await engine.dispose()


