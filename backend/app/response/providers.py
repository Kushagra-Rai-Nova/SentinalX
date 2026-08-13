"""Response automation providers (Phase 9).

Three extension seams, each with a built-in implementation:

- ``ResponseProvider`` executes an infrastructure action. The built-in
  ``SimulationResponseProvider`` never touches infrastructure — it returns a
  structured description of what WOULD happen. Real integrations (FW, EDR,
  IAM, ...) subclass this and are injected into ``ResponseActionService``.
- ``NotificationProvider`` delivers a notification. ``ConsoleNotificationProvider``
  logs it; ``WebhookNotificationProvider`` POSTs to NOTIFICATION_WEBHOOK_URL.
  Teams / Email are additional subclasses.
- ``TicketProvider`` creates an external ticket. ``MockTicketProvider`` returns
  a synthetic ticket.

Safety: simulation is the default and the only mode wired by default. Nothing
here can run a user-supplied command; real integrations decide their own
execution semantics, and none are configured out of the box.
"""

from abc import ABC, abstractmethod

import httpx
import structlog

from app.config import get_settings

logger = structlog.get_logger()

STANDARD_ACTIONS = {"CREATE_TICKET", "SEND_NOTIFICATION", "ADD_IOC_BLOCKLIST"}
ADVANCED_ACTIONS = {"BLOCK_IP", "DISABLE_USER", "ISOLATE_HOST", "RESET_PASSWORD"}
ALL_ACTIONS = STANDARD_ACTIONS | ADVANCED_ACTIONS


class ResponseProviderError(Exception):
    """Raised when a response provider cannot complete an action."""


class ResponseProvider(ABC):
    name = "response"

    @abstractmethod
    async def execute(self, action) -> dict:
        """Execute the action against real infrastructure; return a result dict.

        Never runs a user-supplied command. Implementations map the action's
        action_type / target / parameters onto their own safe integration calls.
        """


class SimulationResponseProvider(ResponseProvider):
    """Dry-run provider: describes the action, touches nothing."""

    name = "simulation"

    async def execute(self, action) -> dict:
        return {
            "simulated": True,
            "provider": self.name,
            "message": (
                f"SIMULATED {action.action_type} on {action.target} "
                f"with params {action.parameters or {}}"
            ),
        }


class NotificationProvider(ABC):
    name = "notification"

    @abstractmethod
    async def send(self, action) -> dict:
        """Deliver a notification for the action; return a delivery result dict."""


class ConsoleNotificationProvider(NotificationProvider):
    name = "console"

    async def send(self, action) -> dict:
        logger.info(
            "response_notification",
            incident_id=str(action.incident_id),
            action_type=action.action_type,
            target=action.target,
            message=action.parameters or {},
        )
        return {"sent": True, "channel": self.name}


class WebhookNotificationProvider(NotificationProvider):
    """POSTs the notification payload to NOTIFICATION_WEBHOOK_URL."""

    name = "webhook"

    def __init__(self, url: str, timeout: float = 10.0, client: httpx.AsyncClient | None = None):
        self._url = url
        self._client = client or httpx.AsyncClient(timeout=timeout)

    async def send(self, action) -> dict:
        payload = {
            "event": "response_action",
            "incident_id": str(action.incident_id),
            "action_type": action.action_type,
            "target": action.target,
            "simulated": action.simulation_mode,
            "parameters": action.parameters or {},
        }
        try:
            resp = await self._client.post(self._url, json=payload)
            resp.raise_for_status()
        except httpx.HTTPError as e:
            raise ResponseProviderError(f"webhook delivery failed: {e}")
        return {"sent": True, "channel": self.name, "status_code": resp.status_code}


class TicketProvider(ABC):
    name = "ticket"

    @abstractmethod
    async def create_ticket(self, incident, action) -> dict:
        """Open an external ticket for the action; return ticket details."""


class MockTicketProvider(TicketProvider):
    name = "mock"

    async def create_ticket(self, incident, action) -> dict:
        return {
            "ticket_number": f"SC-{incident.incident_number:04d}",
            "provider": self.name,
            "summary": f"{action.action_type} on {action.target}",
        }


def build_response_provider(settings=None) -> ResponseProvider:
    # ponytail: real infra integrations subclass ResponseProvider and get wired
    # here behind a config flag when they exist. Simulation is the only default.
    return SimulationResponseProvider()


def build_notification_provider(settings=None) -> NotificationProvider:
    s = settings or get_settings()
    if s.NOTIFICATION_WEBHOOK_URL:
        return WebhookNotificationProvider(s.NOTIFICATION_WEBHOOK_URL)
    return ConsoleNotificationProvider()


def build_ticket_provider(settings=None) -> TicketProvider:
    # ponytail: ServiceNow / Jira subclass TicketProvider and replace this when
    # an external ticketing config flag exists.
    return MockTicketProvider()
