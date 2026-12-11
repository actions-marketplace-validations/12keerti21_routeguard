from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.views.generic import UpdateView


# a project class that happens to share Django's name
class UpdateView(LoginRequiredMixin, PermissionRequiredMixin, UpdateView):
    permission_required = "gym.change"
