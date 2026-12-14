from django.contrib.auth import get_user_model
from rest_framework import serializers

from .models import Account, Contact, Deal

User = get_user_model()


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ["id", "username", "first_name", "last_name", "email"]
        read_only_fields = fields


class ContactSerializer(serializers.ModelSerializer):
    class Meta:
        model = Contact
        fields = [
            "id",
            "account",
            "first_name",
            "last_name",
            "email",
            "phone",
            "title",
            "notes",
            "created_at",
        ]
        read_only_fields = ["id", "created_at"]


class AccountSerializer(serializers.ModelSerializer):
    owner = UserSerializer(read_only=True)
    contact_count = serializers.IntegerField(source="contacts.count", read_only=True)

    class Meta:
        model = Account
        fields = [
            "id",
            "name",
            "website",
            "industry",
            "owner",
            "contact_count",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "owner", "contact_count", "created_at", "updated_at"]


class DealSerializer(serializers.ModelSerializer):
    owner = UserSerializer(read_only=True)

    class Meta:
        model = Deal
        fields = [
            "id",
            "account",
            "owner",
            "name",
            "amount",
            "currency",
            "stage",
            "close_date",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "owner", "created_at", "updated_at"]

    def validate_account(self, account: Account) -> Account:
        if account.owner_id != self.context["request"].user.pk:
            raise serializers.ValidationError("Unknown account.")
        return account
