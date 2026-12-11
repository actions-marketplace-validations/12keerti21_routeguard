from django.contrib.auth.mixins import PermissionRequiredMixin
from django.views.generic import UpdateView
from app.mixins import FormMixin, ProjectPermissionMixin


class ConfigEdit(FormMixin, UpdateView):
    permission_required = "config.change_config"


class ConfigEditChecked(ProjectPermissionMixin, FormMixin, UpdateView):
    permission_required = "config.change_config"


class ConfigEditDjango(PermissionRequiredMixin, UpdateView):
    permission_required = "config.change_config"
