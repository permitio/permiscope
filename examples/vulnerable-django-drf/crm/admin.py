from django.contrib import admin

from .models import Account, Contact, Deal


class ContactInline(admin.TabularInline):
    model = Contact
    extra = 0


@admin.register(Account)
class AccountAdmin(admin.ModelAdmin):
    list_display = ["name", "industry", "owner", "created_at"]
    list_filter = ["industry"]
    search_fields = ["name", "website"]
    inlines = [ContactInline]


@admin.register(Contact)
class ContactAdmin(admin.ModelAdmin):
    list_display = ["last_name", "first_name", "email", "account"]
    search_fields = ["last_name", "first_name", "email"]


@admin.register(Deal)
class DealAdmin(admin.ModelAdmin):
    list_display = ["name", "account", "owner", "stage", "amount", "close_date"]
    list_filter = ["stage"]
    search_fields = ["name", "account__name"]
