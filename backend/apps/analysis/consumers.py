"""WebSocket: live job progress per case. Membership is checked on connect."""

from channels.db import database_sync_to_async
from channels.generic.websocket import AsyncJsonWebsocketConsumer
from django.urls import path


class CaseJobsConsumer(AsyncJsonWebsocketConsumer):
    async def connect(self):
        user = self.scope.get("user")
        case_id = self.scope["url_route"]["kwargs"]["case_id"]
        if not user or not user.is_authenticated or not await self._can_view(user, case_id):
            await self.close(code=4403)
            return
        self.group = f"case_{case_id}"
        await self.channel_layer.group_add(self.group, self.channel_name)
        from apps.analysis.runtime import remember_event_loop

        remember_event_loop()
        # Token mode: the browser offered ["dfir-token", <token>] and needs one of them echoed back.
        await self.accept(subprotocol="dfir-token" if "dfir-token" in (self.scope.get("subprotocols") or []) else None)

    @database_sync_to_async
    def _can_view(self, user, case_id):
        from apps.cases.access import cases_for

        try:
            return cases_for(user).filter(pk=case_id).exists()
        except Exception:
            return False

    async def disconnect(self, code):
        if hasattr(self, "group"):
            await self.channel_layer.group_discard(self.group, self.channel_name)

    async def job_update(self, event):
        await self.send_json({"type": "job", "job": event["job"]})


websocket_urlpatterns = [path("ws/cases/<uuid:case_id>/jobs/", CaseJobsConsumer.as_asgi())]
