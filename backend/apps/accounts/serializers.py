from django.contrib.auth import password_validation
from rest_framework import serializers

from .models import Role, User


class UserSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, required=False)

    class Meta:
        model = User
        fields = ["id", "username", "full_name", "email", "role", "badge_number", "organization",
                  "display_timezone", "is_active", "last_login", "date_joined", "password"]
        read_only_fields = ["last_login", "date_joined"]

    def validate_role(self, value):
        actor = self.context["request"].user
        if value == Role.SUPER_ADMIN and actor.role != Role.SUPER_ADMIN and not actor.is_superuser:
            raise serializers.ValidationError("Only a Super Administrator can grant that role.")
        return value

    def validate(self, attrs):
        pw = attrs.get("password")
        if pw:
            password_validation.validate_password(pw, self.instance)
        elif self.instance is None:
            raise serializers.ValidationError({"password": "required"})
        return attrs

    def create(self, validated):
        pw = validated.pop("password")
        user = User(**validated)
        user.set_password(pw)
        user.save()
        return user

    def update(self, instance, validated):
        pw = validated.pop("password", None)
        for k, v in validated.items():
            setattr(instance, k, v)
        if pw:
            instance.set_password(pw)
        instance.save()
        return instance


class MeSerializer(serializers.ModelSerializer):
    permissions = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = ["id", "username", "full_name", "email", "role", "badge_number", "organization",
                  "display_timezone", "permissions"]
        read_only_fields = ["username", "role"]

    def get_permissions(self, u):
        return {
            "manage_users": u.is_platform_admin,
            "create_cases": u.role in (Role.SUPER_ADMIN, Role.FORENSIC_ADMIN, Role.LEAD) or u.is_superuser,
            "manage_yara": u.is_platform_admin or u.role == Role.LEAD,
            "view_audit": u.is_platform_admin or u.role == Role.AUDITOR,
            "read_only": u.role == Role.AUDITOR,
        }
