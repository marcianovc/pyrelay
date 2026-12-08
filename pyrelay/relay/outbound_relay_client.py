import asyncio
import logging
from typing import Optional

import websockets
from websockets.exceptions import ConnectionClosed, WebSocketException

from pyrelay.nostr.event import NostrEvent
from pyrelay.nostr.serialize import dumps
from pyrelay.relay.config import settings

logger = logging.getLogger(__name__)


class OutboundRelayClient:
    """
    Client that connects to outbound relays and publishes events.
    Maintains persistent connections with automatic reconnection.
    """

    def __init__(self, relay_urls: list[str]):
        self.relay_urls = relay_urls
        self._connections: dict[str, websockets.WebSocketClientProtocol] = {}
        self._connect_tasks: dict[str, asyncio.Task] = {}
        self._running = False

    async def start(self) -> None:
        """Start connections to all outbound relays."""
        self._running = True
        for url in self.relay_urls:
            await self._ensure_connected(url)

    async def stop(self) -> None:
        """Close all connections."""
        self._running = False
        for task in self._connect_tasks.values():
            task.cancel()
        for ws in self._connections.values():
            await ws.close()
        self._connections.clear()
        self._connect_tasks.clear()

    async def _ensure_connected(self, url: str) -> None:
        """Ensure a connection to the relay exists, reconnecting if needed."""
        if url in self._connections:
            ws = self._connections[url]
            if not ws.closed:
                return

        if url in self._connect_tasks:
            return

        task = asyncio.create_task(self._connect_loop(url))
        self._connect_tasks[url] = task

    async def _connect_loop(self, url: str) -> None:
        """Connection loop with exponential backoff."""
        backoff = 1
        max_backoff = 60

        while self._running:
            try:
                logger.info("Connecting to outbound relay: %s", url)
                ws = await websockets.connect(url, ping_interval=20, ping_timeout=10)
                self._connections[url] = ws
                self._connect_tasks.pop(url, None)
                logger.info("Connected to outbound relay: %s", url)
                backoff = 1

                # Keep connection alive, handle incoming messages (ignore for now)
                async for _ in ws:
                    pass

            except (ConnectionClosed, WebSocketException, OSError) as e:
                logger.warning("Outbound relay %s disconnected: %s", url, e)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Unexpected error with outbound relay %s: %s", url, e)

            self._connections.pop(url, None)
            if not self._running:
                break

            logger.info("Reconnecting to %s in %ds", url, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, max_backoff)

        self._connect_tasks.pop(url, None)

    async def publish(self, event: NostrEvent) -> None:
        """Publish event to all connected outbound relays."""
        if not self._connections:
            return

        disconnected = []

        for url, ws in self._connections.items():
            if ws.closed:
                disconnected.append(url)
                continue

            try:
                # Send raw serialized event text (e.g. ["EVENT", {...}] )
                await ws.send(dumps(event))
                logger.debug("Published event %s to outbound relay %s", event.id, url)
            except (ConnectionClosed, WebSocketException, OSError) as e:
                logger.warning("Failed to publish to %s: %s", url, e)
                disconnected.append(url)
            except Exception as e:
                logger.error("Unexpected error publishing to %s: %s", url, e)
                disconnected.append(url)

        # Trigger reconnection for disconnected relays
        for url in disconnected:
            await self._ensure_connected(url)


_outbound_client: Optional[OutboundRelayClient] = None


async def get_outbound_client() -> Optional[OutboundRelayClient]:
    """Get or create the global outbound relay client."""
    global _outbound_client
    if _outbound_client is None and settings.OUTBOUND_RELAYS:
        _outbound_client = OutboundRelayClient(settings.OUTBOUND_RELAYS)
        await _outbound_client.start()
    return _outbound_client


async def publish_to_outbound(event: NostrEvent) -> None:
    """Convenience function to publish an event to outbound relays."""
    client = await get_outbound_client()
    if client:
        await client.publish(event)