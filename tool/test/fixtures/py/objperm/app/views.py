from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from app.models import Plan


class PlanViewSet(viewsets.ModelViewSet):
    def get_queryset(self):
        return Plan.objects.filter(user=self.request.user)

    @action(detail=True)
    def values(self, request, pk):
        return Response(Plan.objects.get(pk=pk).nutritional_values())

    @action(detail=True)
    def summary(self, request, pk):
        return Response(self.get_object().nutritional_values())
