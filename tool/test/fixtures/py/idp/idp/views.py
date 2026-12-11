from django.contrib.auth.mixins import LoginRequiredMixin
from django.shortcuts import get_object_or_404
from django.views import View
from oauth2_provider.views import ApplicationDelete
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView

from idp.auth import ScimTokenAuth
from idp.models import Source, User


class ScimUserView(APIView):
    permission_classes = [IsAuthenticated]

    def get_authenticators(self):
        return [ScimTokenAuth(self)]

    def delete(self, request, source_slug, user_id):
        User.objects.filter(uuid=user_id).first().delete()


class OpenUserView(APIView):
    permission_classes = [IsAuthenticated]

    def delete(self, request, source_slug, user_id):
        User.objects.filter(uuid=user_id).first().delete()


class AcsView(View):
    def post(self, request, source_slug):
        source = get_object_or_404(Source, slug=source_slug)
        return source.process(request)


class AppDisableView(LoginRequiredMixin, ApplicationDelete):
    def get_queryset(self):
        return super().get_queryset().filter(active=True)

    def delete(self, request, *args, **kwargs):
        self.object = self.get_object()
        self.object.active = False
        self.object.save()
