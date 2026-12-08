import asyncio
import logging

import websockets

from pyrelay.nostr.msgs import NostrAuthChallenge, NostrNoticeUpdate
from pyrelay.nostr.serialize import loads
from pyrelay.relay.bootstrap import get_uow_factory
from pyrelay.relay.client_session import ClientSession
from pyrelay.relay.dispatcher import RelayDispatcher
from pyrelay.relay.nip11 import process_request
from pyrelay.relay.nip_config import nips_config

logger = logging.getLogger(__name__)
dispatcher = RelayDispatcher(uow_factory=get_uow_factory())


async def handler(websocket) -> None:
    client_session = ClientSession(websocket)
    logger.info("New connection conn_uid=%s", client_session.uid)
    try:
        if nips_config.nip_42:
            await client_session.send(NostrAuthChallenge(client_session.challenge))

        while True:
            message = await websocket.recv()
            logger.info("New message from connection conn_uid=%s", client_session.uid)

            try:
                request = loads(message)
                await dispatcher.handle(client_session, request)
            except Exception:
                logger.warning(
                    "Error handling message conn_uid=%s",
                    client_session.uid,
                    exc_info=True,
                )
                await client_session.send(
                    NostrNoticeUpdate("error: could not process message")
                )
    except Exception:
        logger.info("Connection error conn_uid=%s", client_session.uid, exc_info=True)
    finally:
        logger.info("connection closed conn_uid=%s", client_session.uid)
        client_session.close()


async def main() -> None:
    # Start outbound relay client for gossip
    await get_outbound_client()

    start_websocket_server = websockets.serve(
        handler,
        "",
        8001,
        process_request=process_request if nips_config.nip_11 else None,
    )
    await start_websocket_server
    await asyncio.Event().wait()  # run forever


if __name__ == "__main__":
    asyncio.run(main())

from pyrelay.relay.outbound_relay_client import get_outbound_client
