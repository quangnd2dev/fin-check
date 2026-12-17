"""Run the local FastAPI agent and browser UI."""

import uvicorn

from proxy_agent.app import app
from proxy_agent.config import HOST, LOG_LEVEL, PORT


def main():
    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        log_level=LOG_LEVEL.lower(),
        access_log=False,
    )


if __name__ == "__main__":
    main()
