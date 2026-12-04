from django.conf import settings
from django.contrib.auth import authenticate, login, logout
from django.middleware.csrf import get_token
from django.views.decorators.csrf import ensure_csrf_cookie
from django.utils.decorators import method_decorator
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from apps.audit.service import record

from .demo import is_demo_account
from .models import User
from .serializers import MeSerializer, UserSerializer
from .tokens import issue_token, revoke_token


class IsPlatformAdmin(permissions.BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated and request.user.is_platform_admin


@method_decorator(ensure_csrf_cookie, name="get")
class CsrfView(APIView):
    permission_classes = [permissions.AllowAny]

    def get(self, request):
        return Response({"csrfToken": get_token(request)})


class LoginView(APIView):
    permission_classes = [permissions.AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "login"

    def post(self, request):
        username = str(request.data.get("username", ""))[:150]
        password = str(request.data.get("password", ""))
        user = authenticate(request, username=username, password=password)
        if user is None or not user.is_active:
            record(None, "auth.login_failed", details={"username": username}, request=request)
            return Response({"detail": "Invalid credentials."}, status=status.HTTP_401_UNAUTHORIZED)
        record(user, "auth.login", request=request)
        data = MeSerializer(user).data
        if settings.AUTH_MODE == "token":
            data["token"] = issue_token(user)
        else:
            login(request, user)
        return Response(data)


class LogoutView(APIView):
    def post(self, request):
        record(request.user, "auth.logout", request=request)
        if settings.AUTH_MODE == "token":
            revoke_token(request.user)
        else:
            logout(request)
        return Response(status=status.HTTP_204_NO_CONTENT)


class MeView(APIView):
    def get(self, request):
        return Response(MeSerializer(request.user).data)

    def patch(self, request):
        if is_demo_account(request.user):
            return Response({"detail": "The shared demo account's profile cannot be changed."},
                            status=status.HTTP_403_FORBIDDEN)
        s = MeSerializer(request.user, data=request.data, partial=True)
        s.is_valid(raise_exception=True)
        s.save()
        return Response(s.data)


class UserViewSet(viewsets.ModelViewSet):
    serializer_class = UserSerializer
    queryset = User.objects.all().order_by("username")
    search_fields = ["username", "full_name", "email"]
    filterset_fields = ["role", "is_active"]

    def get_permissions(self):
        # Full account records (email, badge, last login) are for administrators; everyone
        # else gets the minimal `directory` needed to add people to a case.
        if self.action == "directory":
            return [permissions.IsAuthenticated()]
        return [IsPlatformAdmin()]

    def get_queryset(self):
        qs = super().get_queryset()
        if not self.request.user.is_platform_admin:
            return qs.filter(is_active=True)
        return qs

    def perform_create(self, serializer):
        u = serializer.save()
        record(self.request.user, "user.create", obj=u, details={"role": u.role}, request=self.request)

    def perform_update(self, serializer):
        u = serializer.save()
        record(self.request.user, "user.update", obj=u, details={k: v for k, v in serializer.validated_data.items() if k != "password"}, request=self.request)

    def destroy(self, request, *args, **kwargs):
        # Accounts are deactivated, never deleted, so audit history keeps its actors.
        u = self.get_object()
        u.is_active = False
        u.save(update_fields=["is_active"])
        record(request.user, "user.deactivate", obj=u, request=request)
        return Response(status=status.HTTP_204_NO_CONTENT)

    @action(detail=False)
    def directory(self, request):
        return Response([{"id": u.id, "username": u.username, "full_name": u.full_name, "role": u.role}
                         for u in User.objects.filter(is_active=True).order_by("username")])
