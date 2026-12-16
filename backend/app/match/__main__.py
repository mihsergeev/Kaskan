"""python -m app.match - сервис сопоставления (контейнер matcher)."""

import asyncio

from app.match.service import main

if __name__ == "__main__":
    asyncio.run(main())
